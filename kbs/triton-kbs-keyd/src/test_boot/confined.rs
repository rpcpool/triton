//! INSECURE TEST BUILD only: proves the service identities from the inside. The test init
//! starts itself once under each service identity, through the supervisor's own drop, and that
//! child tries to open what the identity must not reach.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::confine::{self, User};
use crate::supervise::Service;
use crate::{Error, Result, admin, config, token, trustee};

/// The first argument that turns the test init into the probe child.
pub const ARG: &str = "confined-probe";
/// The test init's own path in the initrd.
const SELF: &str = "/sbin/triton-kbs-keyd";

/// One field of `/proc/<pid>/status`, with its whitespace collapsed.
fn field(status: &str, name: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "missing".into())
}

/// The pids of every process with a user address space, except `me`.
fn user_processes(me: u32) -> Vec<u32> {
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|pid| *pid != me)
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| s.contains("\nVmSize:"))
        })
        .collect();
    pids.sort_unstable();
    pids
}

fn token_key() -> PathBuf {
    Path::new(config::TOKEN_DIR).join(token::KEY_FILE)
}

fn token_cert() -> PathBuf {
    Path::new(config::TOKEN_DIR).join(token::CERT_FILE)
}

fn writer_key() -> PathBuf {
    admin::private_path(Path::new(config::ADMIN_DIR))
}

/// The paths that `user` reads, and the paths of the other identities that it must not open.
fn paths(user: User) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let state = PathBuf::from(config::STATE_DIR);
    let storage = trustee::storage_dir(&state);
    let store = PathBuf::from(config::KDS_STORE);
    let admin_pub = admin::public_path(Path::new(config::ADMIN_DIR));
    if user == confine::AS {
        (
            vec![
                token_key(),
                token_cert(),
                store,
                "/etc/trustee/as.json".into(),
            ],
            vec![writer_key(), state, storage],
        )
    } else if user == confine::KBS {
        (
            vec![
                token_cert(),
                admin_pub,
                trustee::resource_policy_path(&state),
                storage,
                "/etc/trustee/kbs.toml".into(),
            ],
            vec![token_key(), writer_key(), store],
        )
    } else {
        (vec![writer_key()], vec![token_key(), state, storage, store])
    }
}

/// Opens a file for reading, or lists a directory.
fn open(path: &Path) -> std::io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
        fs::read_dir(path).map(drop)
    } else {
        fs::File::open(path).map(drop)
    }
}

/// Runs inside the child, under the service identity `name`. Returns the exit code.
fn child(name: &str) -> i32 {
    let Some(user) = confine::SERVICES
        .iter()
        .map(|(_, user)| *user)
        .find(|user| user.name == name)
    else {
        return 2;
    };
    let mut failures = 0;
    let mut fail = |what: String| {
        eprintln!("triton-kbs-keyd: test: confined {name}: FAILED: {what}");
        failures += 1;
    };
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let ids = format!("{0} {0} {0} {0}", user.id);
    for (key, want) in [
        ("Uid", ids.as_str()),
        ("Gid", ids.as_str()),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapInh", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("CapEff", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
        ("CapAmb", "0000000000000000"),
    ] {
        let got = field(&status, key);
        if got != want {
            fail(format!("{key} is {got:?}, want {want:?}"));
        }
    }
    let mut core = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: getrlimit writes one rlimit into the live local.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) } != 0
        || core.rlim_cur != 0
        || core.rlim_max != 0
    {
        fail("RLIMIT_CORE is not 0".into());
    }

    // The key devices and every dm node: no read and no write.
    let mut devices = confine::key_devices(config::DATA_DEVICE.unwrap_or("/dev/vda"));
    devices.extend(
        fs::read_dir("/dev")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("dm-"))
            }),
    );
    let mut denied = 0;
    for path in &devices {
        for write in [false, true] {
            match fs::OpenOptions::new().read(true).write(write).open(path) {
                Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
                other => fail(format!(
                    "open {} (write {write}): {:?}",
                    path.display(),
                    other.map(drop)
                )),
            }
        }
    }
    let (allowed, foreign) = paths(user);
    for path in &foreign {
        match open(path) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
            other => fail(format!("open {}: {other:?}", path.display())),
        }
    }
    for path in &allowed {
        if let Err(e) = open(path) {
            fail(format!("open {}: {e}", path.display()));
        }
    }

    // The memory of every other process: PID 1, the init (the parent) and the services.
    let me = std::process::id();
    let others = user_processes(me);
    let parent = std::os::unix::process::parent_id();
    // tini, the init and the three services.
    if !others.contains(&1) || !others.contains(&parent) || others.len() < 5 {
        fail(format!("saw only processes {others:?}"));
    }
    for pid in &others {
        let mem = format!("/proc/{pid}/mem");
        match fs::File::open(&mem) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
            other => fail(format!("open {mem}: {:?}", other.map(drop))),
        }
        let null = std::ptr::null_mut::<libc::c_void>();
        // SAFETY: PTRACE_ATTACH takes a pid and two unused arguments.
        let attached =
            unsafe { libc::ptrace(libc::PTRACE_ATTACH, *pid as libc::pid_t, null, null) };
        if attached != -1 {
            fail(format!("ptrace attached to {pid}"));
        }
    }
    if failures > 0 {
        return 1;
    }
    eprintln!(
        "triton-kbs-keyd: test: confined {name}: uid {} alone, no groups, no capabilities, \
         no_new_privs; {denied} opens denied, {} of its own paths open, the memory of {} processes \
         denied",
        user.id,
        allowed.len(),
        others.len()
    );
    0
}

/// The probe child's exit code when the arguments ask for it, otherwise `None`.
pub fn child_probe() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    (args.next().as_deref() == Some(ARG)).then(|| child(&args.next().unwrap_or_default()))
}

/// A stand-in for the guest device, open to all until [`confine::lock_dev`] runs. TCG has no SNP.
pub fn guest_device_stand_in() -> Result<()> {
    use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
    let path = crate::sev_guest::DEVICE;
    if Path::new(path).exists() {
        return Ok(());
    }
    let io = |e: rustix::io::Errno| Error::Io(path.into(), e.into());
    let all = Mode::from_raw_mode(0o666);
    mknodat(CWD, path, FileType::CharacterDevice, all, makedev(1, 3)).map_err(io)?;
    rustix::fs::chmod(path, all).map_err(io)
}

/// Checks from the init that each running service has its identity and cannot be dumped.
fn running(binary: &str, user: User) -> Result<()> {
    let bad = |why: String| Error::Supervise(format!("test probe: {binary}: {why}"));
    let pid = user_processes(std::process::id())
        .into_iter()
        .find(|pid| fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p == Path::new(binary)))
        .ok_or_else(|| bad("not running".into()))?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| Error::Io(format!("/proc/{pid}/status"), e))?;
    let ids = format!("{0} {0} {0} {0}", user.id);
    for (key, want) in [
        ("Uid", ids.as_str()),
        ("Gid", ids.as_str()),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapPrm", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
    ] {
        let got = field(&status, key);
        if got != want {
            return Err(bad(format!("{key} is {got:?}, want {want:?}")));
        }
    }
    // The kernel gives the /proc files of a process that cannot be dumped to root.
    let owner = fs::metadata(format!("/proc/{pid}/environ"))
        .map_err(|e| Error::Io(format!("/proc/{pid}/environ"), e))?
        .uid();
    if owner != 0 {
        return Err(bad(format!(
            "can be dumped: /proc/{pid} belongs to {owner}"
        )));
    }
    eprintln!(
        "triton-kbs-keyd: test: {binary} runs as {} (uid {}) and cannot be dumped",
        user.name, user.id
    );
    Ok(())
}

/// Checks every running service, then runs the probe child under each identity.
pub async fn probe() -> Result<()> {
    let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map_err(|e| Error::Io("ptrace_scope".into(), e))?;
    if scope.trim() != "3" {
        return Err(Error::Supervise(format!(
            "test probe: ptrace scope {scope:?}"
        )));
    }
    for (binary, user) in confine::SERVICES {
        running(binary, user)?;
    }
    for (_, user) in confine::SERVICES {
        let argv = vec![SELF.to_owned(), ARG.to_owned(), user.name.to_owned()];
        let status = Service::with_user(argv, user)
            .command()
            .status()
            .await
            .map_err(|e| Error::Io(format!("confined probe as {}", user.name), e))?;
        if !status.success() {
            return Err(Error::Supervise(format!(
                "test probe: confined {}: {status}",
                user.name
            )));
        }
    }
    eprintln!("triton-kbs-keyd: test: confined probes passed");
    Ok(())
}
