//! The QEMU command line for the measured launch in `launch.json`.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{Result, err};

/// The fw_cfg item that starts a handoff receiver.
pub const FW_CFG_BOOT_MODE: &str = "opt/one.triton/boot-mode";
/// The boot mode of a handoff receiver.
pub const BOOT_MODE_RECEIVE: &str = "receive";
/// The fw_cfg file with the transfer seal and the chain that a boot adopts.
pub const FW_CFG_ADOPT_SEAL: &str = "opt/one.triton/adopt-seal";
/// The fw_cfg file that the init reads the certificate table from.
pub const FW_CFG_NAME: &str = "opt/one.triton/snp-certs";
/// The fw_cfg item that the init reads the series label from.
pub const FW_CFG_SERIES: &str = "opt/one.triton/series";
/// The fw_cfg file that the init reads the guest VCEK list from.
pub const FW_CFG_GUEST_VCEKS: &str = "opt/one.triton/guest-vceks";

/// `launch.json`: the launch parameters that the measurement assumes.
#[derive(Debug, Clone, Deserialize)]
pub struct Launch {
    pub cmdline: String,
    pub guest_features: String,
    pub host_data: String,
    pub mode: String,
    pub net: Net,
    pub policy: String,
    pub vcpu_type: String,
    pub vcpus: u32,
    pub vmm_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Net {
    pub address: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub port: u16,
    pub handoff_port: u16,
    pub prefix: u8,
}

impl Launch {
    pub fn read(image: &Path) -> Result<Self> {
        let path = image.join("launch.json");
        let raw = std::fs::read(&path).map_err(|e| err!("read {}: {e}", path.display()))?;
        serde_json::from_slice(&raw).map_err(|e| err!("{}: {e}", path.display()))
    }
}

/// The host-side choices: memory, the forwarded port, the QEMU binary, the guest VCEK list and
/// the series label.
/// fw_cfg files are not part of the launch measurement, so none of these changes the identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub memory: u32,
    pub host_port: u16,
    /// The port on 127.0.0.1 that reaches the handoff listener.
    pub handoff_port: u16,
    pub bind: Option<Ipv4Addr>,
    pub qemu: String,
    pub guest_vceks: Option<PathBuf>,
    pub series: Option<String>,
}

/// An operator-supplied path that goes into a QEMU argument. QEMU splits option values on
/// commas, so a comma or a control character could add an option; both fail.
pub fn check_path<'a>(what: &str, path: &'a Path) -> Result<&'a str> {
    let s = path
        .to_str()
        .ok_or_else(|| err!("{what} {}: not UTF-8", path.display()))?;
    if s.is_empty() || s.contains(',') || s.chars().any(char::is_control) {
        return Err(err!(
            "{what} {s:?}: a path for QEMU must be non-empty, with no comma or control character"
        ));
    }
    Ok(s)
}

/// What the VM holds: the identity on a data disk, or a handoff receiver without a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// Serve from the disk. The adoption file of a handoff moves the disk to this VM.
    Hold {
        disk: PathBuf,
        adopt: Option<PathBuf>,
    },
    Receive,
}

/// Refuses an adoption that the guest would refuse: a malformed file, or a blank data disk.
pub fn check_adopt(adopt: &Path, disk: &Path) -> Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let raw = std::fs::read(adopt).map_err(|e| err!("read {}: {e}", adopt.display()))?;
    triton_attest::handoff::adopt::Adopt::parse(&raw)
        .map_err(|e| err!("{}: {e}", adopt.display()))?;
    let fail = |e| err!("read {}: {e}", disk.display());
    let mut file = std::fs::File::open(disk).map_err(fail)?;
    for slot in HEADER_SLOTS {
        let mut sector = [0u8; 512];
        file.seek(SeekFrom::Start(slot)).map_err(fail)?;
        file.read_exact(&mut sector).map_err(fail)?;
        if sector.iter().any(|&b| b != 0) {
            return Ok(());
        }
    }
    Err(err!(
        "the data disk {} is blank: --adopt needs a copy of the sender's data disk",
        disk.display()
    ))
}

/// The byte offsets of the two header slots on the data disk.
const HEADER_SLOTS: [u64; 2] = [0, 4096];

/// The QEMU command line for the measured launch, with the data disk or the receive mode, the
/// user-mode network and the certificate table. `restrict=on` blocks outbound guest traffic.
pub fn argv(
    launch: &Launch,
    image: &Path,
    certs: &Path,
    role: &Role,
    opts: &Options,
) -> Result<Vec<String>> {
    let cpu = launch.vcpu_type.as_str();
    if cpu.is_empty() || !cpu.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(err!("{cpu:?} is not a vCPU type"));
    }
    if launch.guest_features != "0x1" || launch.mode != "snp" || launch.vmm_type != "QEMU" {
        return Err(err!(
            "launch.json asks for a launch this tool does not make"
        ));
    }
    if launch.host_data.len() != 64 || launch.host_data.bytes().any(|b| b != b'0') {
        return Err(err!(
            "launch.json sets HOST_DATA, which this tool does not pass"
        ));
    }
    let policy_ok = launch
        .policy
        .strip_prefix("0x")
        .is_some_and(|h| (1..=16).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if !policy_ok {
        return Err(err!(
            "launch.json policy {:?} is not a hex number",
            launch.policy
        ));
    }
    let net = &launch.net;
    if net.prefix > 30 || launch.vcpus == 0 || launch.vcpus > 512 {
        return Err(err!("launch.json has a bad vCPU count or network prefix"));
    }
    if opts.memory < 128 || opts.host_port == 0 || opts.handoff_port == 0 {
        return Err(err!(
            "--memory must be at least 128, and --host-port and --handoff-port nonzero"
        ));
    }
    // The label goes into a QEMU argument, so only a well-formed one reaches the command.
    if let Some(label) = &opts.series {
        triton_attest::series::check_label(label).map_err(|e| err!("{e}"))?;
    }
    let image_dir = check_path("image", image)?;
    let certs = check_path("certificate table", certs)?;
    let data = match role {
        Role::Hold { disk, .. } => vec![
            "-drive".to_owned(),
            format!(
                "file={},if=none,format=raw,id=data0",
                check_path("disk", disk)?
            ),
            "-device".to_owned(),
            "virtio-blk-pci,drive=data0,disable-legacy=on,iommu_platform=on".to_owned(),
        ],
        Role::Receive => Vec::new(),
    };
    let handoff = match role {
        Role::Hold { adopt: None, .. } => None,
        Role::Hold { adopt: Some(p), .. } => Some(format!(
            "name={FW_CFG_ADOPT_SEAL},file={}",
            check_path("adoption file", p)?
        )),
        Role::Receive => Some(format!(
            "name={FW_CFG_BOOT_MODE},string={BOOT_MODE_RECEIVE}"
        )),
    };
    let guest_vceks = opts
        .guest_vceks
        .as_deref()
        .map(|p| check_path("guest VCEK list", p))
        .transpose()?;
    let cmdline_path = image.join("cmdline");
    let cmdline = std::fs::read_to_string(&cmdline_path)
        .map_err(|e| err!("read {}: {e}", cmdline_path.display()))?;
    if cmdline != launch.cmdline {
        return Err(err!("the image cmdline is not the launch.json cmdline"));
    }
    let mask = u32::MAX
        .checked_shl(32 - u32::from(net.prefix))
        .unwrap_or(0);
    let subnet = Ipv4Addr::from(u32::from(net.address) & mask);
    let bind = opts.bind.map(|a| a.to_string()).unwrap_or_default();
    let public = match role {
        Role::Hold { .. } => format!(
            ",hostfwd=tcp:{bind}:{}-{}:{}",
            opts.host_port, net.address, net.port
        ),
        Role::Receive => String::new(),
    };
    // Whoever reaches the handoff listener can ask for a grant, so loopback is fixed here.
    let handoff_forward = format!(
        "hostfwd=tcp:{}:{}-{}:{}",
        Ipv4Addr::LOCALHOST,
        opts.handoff_port,
        net.address,
        net.handoff_port
    );
    let (vcpus, memory) = (launch.vcpus, opts.memory);
    let file = |n: &str| Path::new(image_dir).join(n).to_string_lossy().into_owned();
    let mut argv: Vec<String> = [
        opts.qemu.as_str(),
        "-enable-kvm",
        "-nodefaults",
        "-display",
        "none",
        "-monitor",
        "none",
        "-no-reboot",
        "-machine",
        "q35,confidential-guest-support=sev0,memory-backend=ram0",
        "-cpu",
        cpu,
        "-smp",
        &format!("{vcpus},maxcpus={vcpus}"),
        "-m",
        &memory.to_string(),
        "-object",
        &format!("memory-backend-memfd,id=ram0,size={memory}M,share=true,prealloc=false"),
        "-object",
        &format!(
            "sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy={},kernel-hashes=on",
            launch.policy
        ),
        "-bios",
        &file("OVMF.fd"),
        "-kernel",
        &file("bzImage"),
        "-initrd",
        &file("initrd.cpio"),
        "-append",
        &cmdline,
        "-netdev",
        &format!(
            "user,id=n0,restrict=on,net={subnet}/{},host={}{public},{handoff_forward}",
            net.prefix, net.gateway
        ),
        "-device",
        "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=",
        "-fw_cfg",
        &format!("name={FW_CFG_NAME},file={certs}"),
        "-serial",
        "stdio",
    ]
    .map(String::from)
    .to_vec();
    argv.extend(data);
    if let Some(item) = handoff {
        argv.extend(["-fw_cfg".into(), item]);
    }
    if let Some(path) = guest_vceks {
        argv.extend([
            "-fw_cfg".into(),
            format!("name={FW_CFG_GUEST_VCEKS},file={path}"),
        ]);
    }
    if let Some(label) = &opts.series {
        argv.extend([
            "-fw_cfg".into(),
            format!("name={FW_CFG_SERIES},string={label}"),
        ]);
    }
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const LAUNCH: &str = include_str!("../../image/launch.json");

    struct Fixture {
        launch: Launch,
        image: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let launch: Launch = serde_json::from_str(LAUNCH).unwrap();
            let image = crate::image::tests::folder(&format!("qemu-{tag}"));
            fs::write(image.join("cmdline"), &launch.cmdline).unwrap();
            Self { launch, image }
        }

        fn argv_with(&self, opts: &Options) -> Result<Vec<String>> {
            self.argv_as(&hold("/d/data.img", None), opts)
        }

        fn argv_as(&self, role: &Role, opts: &Options) -> Result<Vec<String>> {
            argv(
                &self.launch,
                &self.image,
                Path::new("/c/snp-certs.bin"),
                role,
                opts,
            )
        }

        fn argv(&self) -> Vec<String> {
            self.argv_with(&opts()).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.image);
        }
    }

    fn hold(disk: &str, adopt: Option<&str>) -> Role {
        Role::Hold {
            disk: disk.into(),
            adopt: adopt.map(PathBuf::from),
        }
    }

    fn opts() -> Options {
        Options {
            memory: 2048,
            host_port: 443,
            handoff_port: 444,
            bind: None,
            qemu: "qemu-system-x86_64".into(),
            guest_vceks: None,
            series: None,
        }
    }

    fn after<'a>(argv: &'a [String], flag: &str) -> &'a str {
        &argv[argv.iter().position(|a| a == flag).unwrap() + 1]
    }

    #[test]
    fn network_is_user_mode_with_outbound_blocked() {
        let f = Fixture::new("net");
        let argv = f.argv();
        assert_eq!(
            after(&argv, "-netdev"),
            "user,id=n0,restrict=on,net=10.0.2.0/24,host=10.0.2.2,hostfwd=tcp::443-10.0.2.15:443,\
             hostfwd=tcp:127.0.0.1:444-10.0.2.15:444"
        );
        assert!(argv.contains(
            &"virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=".into()
        ));
        let mut o = opts();
        o.host_port = 8443;
        o.bind = Some(Ipv4Addr::LOCALHOST);
        let argv = f.argv_with(&o).unwrap();
        assert!(after(&argv, "-netdev").contains("hostfwd=tcp:127.0.0.1:8443-10.0.2.15:443"));
    }

    /// The forwards of a command line: the host address, the host port and the guest port.
    fn forwards(argv: &[String]) -> Vec<(&str, &str, &str)> {
        after(argv, "-netdev")
            .split(',')
            .filter(|item| item.starts_with("hostfwd="))
            .map(|item| {
                let (host, guest) = item.split_once('-').unwrap();
                let (address, port) = host["hostfwd=tcp:".len()..].split_once(':').unwrap();
                (address, port, guest.split_once(':').unwrap().1)
            })
            .collect()
    }

    #[test]
    fn the_handoff_listener_is_on_loopback_whatever_the_public_bind_is() {
        let f = Fixture::new("handoff-net");
        for bind in [
            None,
            Some(Ipv4Addr::UNSPECIFIED),
            Some(Ipv4Addr::new(192, 0, 2, 5)),
        ] {
            let mut o = opts();
            o.bind = bind;
            o.handoff_port = 8444;
            let handoff = ("127.0.0.1", "8444", "444");
            let argv = f.argv_with(&o).unwrap();
            let all = forwards(&argv);
            assert_eq!((all.len(), all[1]), (2, handoff), "{bind:?}");
            // A receiver has no public listener, so nothing forwards to it.
            let argv = f.argv_as(&Role::Receive, &o).unwrap();
            assert_eq!(forwards(&argv), [handoff], "{bind:?}");
        }
    }

    #[test]
    fn measured_parameters_come_from_launch_json() {
        let f = Fixture::new("measured");
        let argv = f.argv();
        assert_eq!(argv[0], "qemu-system-x86_64");
        assert_eq!(after(&argv, "-cpu"), "EPYC-v4");
        assert_eq!(after(&argv, "-smp"), "4,maxcpus=4");
        assert_eq!(after(&argv, "-append"), f.launch.cmdline);
        assert!(argv.contains(
            &"sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,kernel-hashes=on".into()
        ));
        assert_eq!(
            after(&argv, "-fw_cfg"),
            "name=opt/one.triton/snp-certs,file=/c/snp-certs.bin"
        );
        assert_eq!(
            after(&argv, "-drive"),
            "file=/d/data.img,if=none,format=raw,id=data0"
        );
        assert_eq!(
            after(&argv, "-bios"),
            format!("{}/OVMF.fd", f.image.display())
        );
        assert_eq!(after(&argv, "-serial"), "stdio");
        assert!(argv.contains(&"-no-reboot".into()));
    }

    #[test]
    fn the_guest_vcek_list_is_a_second_fw_cfg_file() {
        let f = Fixture::new("guest");
        assert_eq!(f.argv().iter().filter(|a| *a == "-fw_cfg").count(), 1);
        let mut o = opts();
        o.guest_vceks = Some("/c/guest-vceks/ab.bin".into());
        let argv = f.argv_with(&o).unwrap();
        assert_eq!(
            argv[argv.len() - 2..],
            [
                "-fw_cfg".to_owned(),
                "name=opt/one.triton/guest-vceks,file=/c/guest-vceks/ab.bin".to_owned()
            ]
        );
    }

    #[test]
    fn the_series_label_is_a_fw_cfg_string() {
        let f = Fixture::new("series");
        assert!(!f.argv().iter().any(|a| a.contains(FW_CFG_SERIES)));
        let mut o = opts();
        o.series = Some("a".into());
        let argv = f.argv_with(&o).unwrap();
        assert_eq!(
            argv[argv.len() - 2..],
            [
                "-fw_cfg".to_owned(),
                "name=opt/one.triton/series,string=a".to_owned()
            ]
        );
        // A label that could add a QEMU option makes no command.
        for bad in ["", "A", "a,file=/etc/shadow", "a b", "a23456789"] {
            o.series = Some(bad.into());
            assert!(f.argv_with(&o).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_changed_cmdline_host_data_or_policy_fails() {
        let mut f = Fixture::new("changed");
        fs::write(f.image.join("cmdline"), format!("{} x", f.launch.cmdline)).unwrap();
        assert!(f.argv_with(&opts()).is_err());
        fs::write(f.image.join("cmdline"), &f.launch.cmdline).unwrap();
        let good = f.launch.clone();
        f.launch.host_data = format!("01{}", &good.host_data[2..]);
        assert!(f.argv_with(&opts()).is_err());
        f.launch = good.clone();
        f.launch.policy = "0x30000,kernel-hashes=off".into();
        assert!(f.argv_with(&opts()).is_err());
        f.launch = good.clone();
        f.launch.vcpu_type = "EPYC-v4,pmu=on".into();
        assert!(f.argv_with(&opts()).is_err());
        f.launch = good;
        f.argv();
    }

    #[test]
    fn paths_with_qemu_metacharacters_fail() {
        let f = Fixture::new("paths");
        for (certs, disk) in [
            ("/c/a,b.bin", "/d/data.img"),
            ("/c/snp-certs.bin", "/d/data.img,if=floppy"),
            ("/c/snp-certs.bin", "/d/data\n.img"),
            ("/c/snp-certs.bin", ""),
        ] {
            let e = argv(
                &f.launch,
                &f.image,
                Path::new(certs),
                &hold(disk, None),
                &opts(),
            )
            .unwrap_err();
            assert!(e.0.contains("no comma"), "{e}");
        }
        let mut o = opts();
        o.guest_vceks = Some("/c/a,b.bin".into());
        assert!(f.argv_with(&o).unwrap_err().0.contains("no comma"));
        assert!(check_path("image", Path::new("/nix/store/x,y")).is_err());
        assert!(check_path("image", Path::new("/nix/store/x-y")).is_ok());
    }

    #[test]
    fn a_receiver_has_no_disk_and_a_holder_no_boot_mode() {
        let f = Fixture::new("receive");
        let handoff = [FW_CFG_BOOT_MODE, FW_CFG_ADOPT_SEAL];
        let plain = f.argv();
        assert!(!plain.iter().any(|a| handoff.iter().any(|n| a.contains(n))));
        let argv = f.argv_as(&Role::Receive, &opts()).unwrap();
        assert!(
            !argv
                .iter()
                .any(|a| a == "-drive" || a.contains("virtio-blk"))
        );
        assert!(argv.contains(&"name=opt/one.triton/boot-mode,string=receive".into()));
        assert!(!argv.iter().any(|a| a.contains(FW_CFG_ADOPT_SEAL)));
    }

    #[test]
    fn an_adoption_adds_the_file_to_the_normal_boot() {
        let f = Fixture::new("adopt");
        let argv = f
            .argv_as(&hold("/d/data.img", Some("/h/adopt.bin")), &opts())
            .unwrap();
        let item = "name=opt/one.triton/adopt-seal,file=/h/adopt.bin";
        let at = argv.iter().position(|a| a == item).unwrap();
        let mut rest = argv.clone();
        assert_eq!(rest.drain(at - 1..=at).next().unwrap(), "-fw_cfg");
        assert_eq!(rest, f.argv());
        let bad = hold("/d/data.img", Some("/h/a,b.bin"));
        assert!(f.argv_as(&bad, &opts()).unwrap_err().0.contains("no comma"));
    }

    #[test]
    fn an_adoption_needs_a_whole_file_and_a_disk_with_a_header() {
        use triton_attest::handoff::{Record, RecordFrom, RecordTo, adopt::Adopt, chain::Link};
        let f = Fixture::new("adopt-check");
        let (file, disk) = (f.image.join("adopt.bin"), f.image.join("data.img"));
        let record = Record {
            ca_epoch: 0,
            entry: String::new(),
            from: RecordFrom {
                chip_id: "01".repeat(64),
                measurement: "02".repeat(48),
                release: "kbs-v0.1.0".into(),
            },
            generation: 1,
            genesis: "03".repeat(64),
            grants: 1,
            parent: "03".repeat(64),
            to: RecordTo {
                chip_id: "04".repeat(64),
                handoff_authority: "05".repeat(64),
                hpke_pub: "AAAA".into(),
                measurement: "02".repeat(48),
                release: "kbs-v0.1.0".into(),
            },
            v: 1,
        };
        let link = Link {
            accept_report: vec![1],
            accept_vcek: vec![1],
            approval: Vec::new(),
            entry: Vec::new(),
            record: record.canonical_json().unwrap(),
            report: vec![1],
            vcek: vec![1],
        };
        fs::write(&file, Adopt::encode(&[1; 100], &link).unwrap()).unwrap();
        let mut data = vec![0u8; 8192];
        fs::write(&disk, &data).unwrap();
        let e = check_adopt(&file, &disk).unwrap_err();
        assert!(e.0.contains("is blank"), "{e}");
        for slot in [0, 4096] {
            data.fill(0);
            data[slot..slot + 8].copy_from_slice(b"TKBSDISK");
            fs::write(&disk, &data).unwrap();
            check_adopt(&file, &disk).unwrap();
        }
        fs::write(&file, b"TKBSADPT").unwrap();
        assert!(check_adopt(&file, &disk).is_err());
        assert!(check_adopt(&f.image.join("none"), &disk).is_err());
    }
}
