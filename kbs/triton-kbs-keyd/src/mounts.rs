//! The filesystems triton-kbs-keyd mounts. PID 1 is tini, which mounts nothing.
//! The plan is fixed at build time; any failed mount is fatal.

use std::path::Path;
use std::time::Duration;

use crate::{Error, Result};

/// The `MS_*` flags this crate uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    pub nosuid: bool,
    pub nodev: bool,
    pub noexec: bool,
}

const LOCKED: Flags = Flags {
    nosuid: true,
    nodev: true,
    noexec: true,
};

/// One mount(2) call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub flags: Flags,
    pub data: Option<String>,
}

/// How long [`wait_for`] waits for the data disk node.
pub const DEVICE_WAIT: Duration = Duration::from_secs(10);

fn simple(source: &str, target: &str, fstype: &str, flags: Flags, data: Option<&str>) -> Mount {
    Mount {
        source: source.into(),
        target: target.into(),
        fstype: fstype.into(),
        flags,
        data: data.map(Into::into),
    }
}

/// The kernel filesystems: /proc, /sys, devtmpfs on /dev and a tmpfs on /run.
pub fn kernel_plan() -> Vec<Mount> {
    let dev = Flags {
        nosuid: true,
        noexec: true,
        nodev: false,
    };
    vec![
        simple("proc", "/proc", "proc", LOCKED, None),
        simple("sysfs", "/sys", "sysfs", LOCKED, None),
        simple("devtmpfs", "/dev", "devtmpfs", dev, Some("mode=0755")),
        simple("tmpfs", "/run", "tmpfs", LOCKED, Some("mode=0755")),
    ]
}

/// Checks the build-time data disk device: a plain path under /dev.
pub fn data_device(device: Option<&str>) -> Result<&str> {
    let device =
        device.ok_or_else(|| Error::Config("the build sets no data disk device".into()))?;
    let under_dev = device.strip_prefix("/dev/").is_some_and(|rest| {
        !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_graphic())
            && rest
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
    });
    if !under_dev {
        return Err(Error::Config(format!(
            "data disk device {device:?} is not a path under /dev"
        )));
    }
    Ok(device)
}

/// The mount of the opened data area on `state_dir`. It fails closed on a malformed config.
pub fn data_mount(source: &str, fstype: &str, state_dir: &str) -> Result<Mount> {
    if fstype.is_empty() || !fstype.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Error::Config(format!(
            "data disk filesystem {fstype:?} is not a filesystem name"
        )));
    }
    if !state_dir.starts_with('/') || state_dir == "/" {
        return Err(Error::Config(format!(
            "state dir {state_dir:?} is not absolute"
        )));
    }
    Ok(simple(
        source,
        state_dir,
        fstype,
        LOCKED,
        Some("errors=remount-ro"),
    ))
}

/// The system calls [`apply`] needs. [`System`] makes them; tests record them.
pub trait Mounter {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()>;
    fn exists(&self, path: &Path) -> bool;
    fn sleep(&self, duration: Duration);
    fn mount(&self, mount: &Mount) -> std::io::Result<()>;
}

/// Waits up to [`DEVICE_WAIT`] for the data disk node, which devtmpfs creates.
pub fn wait_for(device: &str, mounter: &dyn Mounter) -> Result<()> {
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    while !mounter.exists(Path::new(device)) {
        if waited >= DEVICE_WAIT {
            return Err(Error::Config(format!(
                "data disk {device} did not appear within {DEVICE_WAIT:?}"
            )));
        }
        mounter.sleep(step);
        waited += step;
    }
    Ok(())
}

/// Mounts the plan in order and stops at the first failure.
pub fn apply(plan: &[Mount], mounter: &dyn Mounter) -> Result<()> {
    for m in plan {
        mounter
            .create_dir_all(Path::new(&m.target))
            .map_err(|e| Error::Io(format!("create {}", m.target), e))?;
        mounter
            .mount(m)
            .map_err(|e| Error::Io(format!("mount {} on {}", m.fstype, m.target), e))?;
    }
    Ok(())
}

/// The real mount(2) calls.
#[cfg(target_os = "linux")]
pub struct System;

#[cfg(target_os = "linux")]
impl Mounter for System {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(path)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn mount(&self, m: &Mount) -> std::io::Result<()> {
        use rustix::mount::MountFlags;
        let mut flags = MountFlags::empty();
        flags.set(MountFlags::NOSUID, m.flags.nosuid);
        flags.set(MountFlags::NODEV, m.flags.nodev);
        flags.set(MountFlags::NOEXEC, m.flags.noexec);
        let data = m
            .data
            .as_deref()
            .map(std::ffi::CString::new)
            .transpose()
            .map_err(std::io::Error::other)?;
        rustix::mount::mount(
            m.source.as_str(),
            m.target.as_str(),
            m.fstype.as_str(),
            flags,
            data.as_deref(),
        )
        .map_err(std::io::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
        device_after: Option<usize>,
        polls: RefCell<usize>,
        fail_target: Option<&'static str>,
    }

    impl Mounter for Fake {
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("mkdir {}", path.display()));
            Ok(())
        }

        fn exists(&self, _: &Path) -> bool {
            let mut polls = self.polls.borrow_mut();
            *polls += 1;
            self.device_after.is_some_and(|n| *polls > n)
        }

        fn sleep(&self, _: Duration) {}

        fn mount(&self, m: &Mount) -> std::io::Result<()> {
            if self.fail_target == Some(m.target.as_str()) {
                return Err(std::io::Error::from_raw_os_error(16));
            }
            self.calls.borrow_mut().push(format!("mount {}", m.target));
            Ok(())
        }
    }

    const STATE: &str = "/var/lib/triton-kbs";

    #[test]
    fn kernel_plan_is_locked_down() {
        let plan = kernel_plan();
        let targets: Vec<_> = plan.iter().map(|m| m.target.as_str()).collect();
        assert_eq!(targets, ["/proc", "/sys", "/dev", "/run"]);
        assert!(plan.iter().all(|m| m.flags.nosuid && m.flags.noexec));
        assert!(
            plan.iter()
                .filter(|m| m.target != "/dev")
                .all(|m| m.flags.nodev)
        );
    }

    #[test]
    fn data_config_fails_closed() {
        assert!(matches!(data_device(None), Err(Error::Config(_))));
        for device in [
            "",
            "vdb",
            "/dev/",
            "/dev/../vdb",
            "/tmp/vdb",
            "/dev//vdb",
            "/dev/v db",
            "/dev/vd\nb",
        ] {
            assert!(data_device(Some(device)).is_err(), "{device}");
        }
        assert_eq!(data_device(Some("/dev/vda")).unwrap(), "/dev/vda");
        assert!(data_device(Some("/dev/disk/by-id/virtio-kbs")).is_ok());
        let data = data_mount("/dev/mapper/x", "ext4", STATE).unwrap();
        assert_eq!((data.target.as_str(), data.flags), (STATE, LOCKED));
        for fstype in ["", "ext4,ro", "ext 4"] {
            assert!(
                data_mount("/dev/mapper/x", fstype, STATE).is_err(),
                "{fstype}"
            );
        }
        assert!(data_mount("/dev/mapper/x", "ext4", "relative").is_err());
        assert!(data_mount("/dev/mapper/x", "ext4", "/").is_err());
    }

    #[test]
    fn apply_mounts_in_order() {
        let fake = Fake::default();
        apply(&kernel_plan(), &fake).unwrap();
        let calls = fake.calls.into_inner();
        assert_eq!(calls.len(), 8);
        assert_eq!(calls[4], "mkdir /dev");
        assert_eq!(calls[7], "mount /run");
    }

    #[test]
    fn apply_stops_at_the_first_failure() {
        let fake = Fake {
            fail_target: Some("/dev"),
            ..Fake::default()
        };
        let err = apply(&kernel_plan(), &fake).unwrap_err();
        assert!(matches!(err, Error::Io(..)), "{err}");
        assert!(!fake.calls.into_inner().iter().any(|c| c == "mount /run"));
    }

    #[test]
    fn wait_for_polls_until_the_disk_appears() {
        let fake = Fake {
            device_after: Some(3),
            ..Fake::default()
        };
        wait_for("/dev/vda", &fake).unwrap();
        assert_eq!(fake.polls.into_inner(), 4);
        let err = wait_for("/dev/vda", &Fake::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "build configuration: data disk /dev/vda did not appear within 10s"
        );
    }
}
