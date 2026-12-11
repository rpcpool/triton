//! The identities of the supervised services and the modes that keep them apart. Each service
//! runs under its own uid and gid with no groups, no capabilities and `no_new_privs`, inside
//! Landlock rules that name the files and TCP ports it uses.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use triton_kbs_sandbox::console;

use crate::{Error, Result};

/// A compiled-in identity. The uid equals the gid, and the initrd holds no `/etc/passwd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    pub name: &'static str,
    pub id: u32,
}

/// Trustee's attestation service. It reads the token key and the VCEK store.
pub const AS: User = User {
    name: "as",
    id: 601,
};
/// Trustee's KBS. It owns the resource storage and reads the token certificate and `admin.pub`.
pub const KBS: User = User {
    name: "kbs",
    id: 602,
};
/// `triton-kbs-writer`. It reads the per-boot admin key.
pub const WRITER: User = User {
    name: "writer",
    id: 603,
};

/// `triton-kbs-front`. It owns no file: it gets the listener and its channel as descriptors.
pub const FRONT: User = User {
    name: "front",
    id: 604,
};

/// `triton-kbs-relverify`. It owns no file and reaches no port: it gets one socket.
pub const RELVERIFY: User = User {
    name: "relverify",
    id: 605,
};

/// The release verifier's binary. The key holder starts it for one question, never as a service.
pub const RELVERIFY_BINARY: &str = "/sbin/triton-kbs-relverify";

/// The front's binary. The supervisor links this one service to the key holder.
pub const FRONT_BINARY: &str = "/sbin/triton-kbs-front";

/// The writer's binary.
pub const WRITER_BINARY: &str = "/sbin/triton-kbs-writer";

/// The identity of each binary that the key holder starts. A command outside this table does
/// not start.
pub const SERVICES: [(&str, User); 5] = [
    ("/sbin/grpc-as", AS),
    ("/sbin/kbs", KBS),
    (WRITER_BINARY, WRITER),
    (FRONT_BINARY, FRONT),
    (RELVERIFY_BINARY, RELVERIFY),
];

/// The services that run for the life of the VM: every binary of [`SERVICES`] but the verifier.
pub fn supervised() -> impl Iterator<Item = (&'static str, User)> {
    SERVICES
        .into_iter()
        .filter(|(binary, _)| *binary != RELVERIFY_BINARY)
}

/// The identity that the service binary `path` runs under.
pub fn service_user(path: &str) -> Result<User> {
    SERVICES
        .iter()
        .find(|(binary, _)| *binary == path)
        .map(|(_, user)| *user)
        .ok_or_else(|| Error::Config(format!("service {path:?} has no identity")))
}

/// The writer's name index on the data disk, a directory of the state directory.
pub const WRITER_INDEX: &str = "writer";

/// The files and TCP ports of the service that runs `program` as `user`. Trustee's two services
/// get the paths that their configs name. The writer gets its key and its index. The front and
/// the release verifier get no file at all, and the verifier no port.
#[cfg(target_os = "linux")]
pub fn rules(user: User, program: &str) -> triton_kbs_sandbox::fence::Rules {
    use crate::config::{
        ADMIN_DIR, AS_CONFIG, AS_PORT, KBS_CONFIG, KDS_STORE, STATE_DIR, TOKEN_DIR, TRUSTEE_PORT,
        WRITER_PORT,
    };
    let token = |file: &str| Path::new(TOKEN_DIR).join(file);
    let state = Path::new(STATE_DIR);
    let mut rules = triton_kbs_sandbox::fence::Rules {
        execute: vec![program.into()],
        ..Default::default()
    };
    if user == AS {
        rules.read = vec![
            AS_CONFIG.into(),
            token(crate::token::KEY_FILE),
            token(crate::token::CERT_FILE),
            KDS_STORE.into(),
        ];
        rules.bind = vec![AS_PORT];
    } else if user == KBS {
        rules.read = vec![
            KBS_CONFIG.into(),
            token(crate::token::CERT_FILE),
            crate::admin::public_path(Path::new(ADMIN_DIR)),
        ];
        rules.write = vec![crate::trustee::storage_dir(state)];
        rules.bind = vec![TRUSTEE_PORT];
        rules.connect = vec![AS_PORT];
    } else if user == WRITER {
        rules.read = vec![crate::admin::private_path(Path::new(ADMIN_DIR))];
        rules.write = vec![state.join(WRITER_INDEX)];
        rules.bind = vec![WRITER_PORT];
        rules.connect = vec![TRUSTEE_PORT];
    } else if user == FRONT {
        rules.connect = vec![TRUSTEE_PORT, WRITER_PORT];
    }
    rules
}

/// The directory that the service of `user` gets as an open descriptor, its last argument.
/// The writer reaches its index only through it, so it needs no way into the state directory.
pub fn handoff(user: User) -> Option<PathBuf> {
    (user == WRITER).then(|| Path::new(crate::config::STATE_DIR).join(WRITER_INDEX))
}

/// Makes the directory `name` in `parent` for `uid` and `gid` (0700), or takes an existing one.
/// A link in its place fails.
#[cfg(target_os = "linux")]
pub fn own_dir(parent: &Path, name: &str, uid: u32, gid: u32) -> Result<()> {
    use rustix::fs::{Gid, Mode, OFlags, Uid, fchmod, fchown, mkdirat, open, openat};
    let path = parent.join(name);
    let io = |e: rustix::io::Errno| Error::Io(path.display().to_string(), e.into());
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let parent = open(parent, flags, Mode::empty()).map_err(io)?;
    match mkdirat(&parent, name, Mode::RWXU) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(io(e)),
    }
    let dir = openat(&parent, name, flags, Mode::empty()).map_err(io)?;
    fchown(&dir, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(io)?;
    fchmod(&dir, Mode::RWXU).map_err(io)
}

/// The sysctls that the init sets before any other process starts. Yama scope 3 forbids every
/// ptrace attach and every `/proc/<pid>/mem` open, and no later write can lower it.
pub const SYSCTLS: [(&str, &str); 4] = [
    ("kernel/yama/ptrace_scope", "3"),
    ("fs/suid_dumpable", "0"),
    ("fs/protected_hardlinks", "1"),
    ("fs/protected_symlinks", "1"),
];

/// Writes [`SYSCTLS`] under `root` (`/proc/sys`) and reads each back. A kernel without Yama fails here.
pub fn apply_sysctls(root: &Path) -> Result<()> {
    for (key, value) in SYSCTLS {
        let path = root.join(key);
        let io = |e| Error::Io(path.display().to_string(), e);
        fs::write(&path, value).map_err(io)?;
        if fs::read_to_string(&path).map_err(io)?.trim() != value {
            return Err(Error::Config(format!("sysctl {key} did not take {value}")));
        }
    }
    Ok(())
}

/// Device nodes that every process may open. Every other node is for root alone.
pub const OPEN_DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];

fn is_device(meta: &fs::Metadata) -> bool {
    meta.file_type().is_block_device() || meta.file_type().is_char_device()
}

/// Sets every device node under `dev`, except [`OPEN_DEVICES`] at its top, to mode 0600 root.
/// Returns the nodes it locked.
pub fn lock_devices(dev: &Path) -> Result<Vec<PathBuf>> {
    let mut locked = Vec::new();
    let mut dirs = vec![dev.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let io = |e| Error::Io(dir.display().to_string(), e);
        for entry in fs::read_dir(&dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(io)?;
            if meta.is_dir() {
                dirs.push(path);
            } else if is_device(&meta) {
                let open = dir == dev
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| OPEN_DEVICES.contains(&name));
                if !open {
                    let io = |e| Error::Io(path.display().to_string(), e);
                    std::os::unix::fs::lchown(&path, Some(0), Some(0)).map_err(io)?;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(io)?;
                    locked.push(path);
                }
            }
        }
    }
    locked.sort();
    Ok(locked)
}

/// Checks that each path is a device node of root with no group or other access.
pub fn require_locked(paths: &[&Path]) -> Result<()> {
    for path in paths {
        let meta = fs::metadata(path).map_err(|e| Error::Io(path.display().to_string(), e))?;
        if !is_device(&meta) || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(Error::Config(format!(
                "{} is not a device node for root alone (uid {}, mode {:o})",
                path.display(),
                meta.uid(),
                meta.mode() & 0o7777
            )));
        }
    }
    Ok(())
}

/// The device nodes that hold or reach TMK: the guest device, the data disk and the dm nodes.
#[cfg(target_os = "linux")]
pub fn key_devices(data_device: &str) -> Vec<PathBuf> {
    [crate::sev_guest::DEVICE, data_device, "/dev/mapper/control"]
        .into_iter()
        .map(PathBuf::from)
        .chain(
            [crate::disk::INTEGRITY_NAME, crate::disk::CRYPT_NAME]
                .into_iter()
                .map(|name| Path::new("/dev/mapper").join(name)),
        )
        .collect()
}

/// Locks `/dev` and checks the key devices. Call it after the data disk opens and before any
/// service starts.
#[cfg(target_os = "linux")]
pub fn lock_dev(data_device: &str) -> Result<()> {
    let locked = lock_devices(Path::new("/dev"))?;
    let keys = key_devices(data_device);
    require_locked(&keys.iter().map(PathBuf::as_path).collect::<Vec<_>>())?;
    console!(
        "triton-kbs-keyd: locked {} device nodes for root alone",
        locked.len()
    );
    Ok(())
}

/// Sets the group and mode of a path that root owns. `gid` reads it when `mode` has group bits.
pub fn share_with(path: &Path, gid: u32, mode: u32) -> Result<()> {
    let io = |e| Error::Io(path.display().to_string(), e);
    std::os::unix::fs::chown(path, None, Some(gid)).map_err(io)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io)
}

/// Sets the group and mode of every directory and file under `root`, without following links.
pub fn share_tree(root: &Path, gid: u32, dir_mode: u32, file_mode: u32) -> Result<()> {
    let meta = fs::symlink_metadata(root).map_err(|e| Error::Io(root.display().to_string(), e))?;
    if meta.is_dir() {
        share_with(root, gid, dir_mode)?;
        let io = |e| Error::Io(root.display().to_string(), e);
        for entry in fs::read_dir(root).map_err(io)? {
            share_tree(&entry.map_err(io)?.path(), gid, dir_mode, file_mode)?;
        }
        Ok(())
    } else if meta.is_file() {
        share_with(root, gid, file_mode)
    } else {
        Err(Error::Config(format!(
            "{} is not a file or directory",
            root.display()
        )))
    }
}

/// Why a privilege drop failed, as the errno of the failed step.
#[cfg(target_os = "linux")]
fn last() -> io::Error {
    io::Error::last_os_error()
}

/// Turns this process into `user` for good: no groups, no capabilities, `no_new_privs`, no core
/// dumps and umask 077. It runs between fork and exec, so it makes only direct system calls.
#[cfg(target_os = "linux")]
pub fn drop_to(user: User) -> io::Result<()> {
    let id = user.id;
    // prctl reads every argument as an unsigned long.
    const ZERO: libc::c_ulong = 0;
    const ONE: libc::c_ulong = 1;
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: each call takes plain integers or a pointer to a live local, and none allocates.
    unsafe {
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            return Err(last());
        }
        libc::umask(0o077);
        // The bounding set ends at the first capability number that the kernel does not know.
        for cap in 0..64 as libc::c_ulong {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, ZERO, ZERO, ZERO) != 0 {
                if last().raw_os_error() == Some(libc::EINVAL) {
                    break;
                }
                return Err(last());
            }
        }
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(id, id, id) != 0
            || libc::setresuid(id, id, id) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ONE, ZERO, ZERO, ZERO) != 0
        {
            return Err(last());
        }
        // A drop that did not take, or that root can undo, must not reach exec.
        let (mut r, mut e, mut s) = (0, 0, 0);
        if libc::getresuid(&mut r, &mut e, &mut s) != 0 || [r, e, s] != [id; 3] {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if libc::getresgid(&mut r, &mut e, &mut s) != 0 || [r, e, s] != [id; 3] {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if libc::getgroups(0, std::ptr::null_mut()) != 0 || libc::setuid(0) == 0 {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_service_has_its_own_identity() {
        let mut ids: Vec<u32> = SERVICES.iter().map(|(_, user)| user.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SERVICES.len());
        assert!(ids.iter().all(|id| *id != 0));
        assert_eq!(service_user("/sbin/kbs").unwrap(), KBS);
        assert_eq!(service_user("/sbin/grpc-as").unwrap(), AS);
        assert_eq!(service_user("/sbin/triton-kbs-writer").unwrap(), WRITER);
        assert_eq!(service_user("/sbin/triton-kbs-front").unwrap(), FRONT);
        assert_eq!(
            service_user("/sbin/triton-kbs-relverify").unwrap(),
            RELVERIFY
        );
        for other in ["/sbin/tini", "/bin/sh", "kbs", "/sbin/kbs "] {
            assert!(service_user(other).is_err(), "{other}");
        }
    }

    /// The identities cover exactly the services that the image starts.
    #[test]
    fn the_build_starts_only_services_with_an_identity() {
        let spec = "/sbin/grpc-as --socket 127.0.0.1:50004 --config-file /etc/trustee/as.json; \
                    /sbin/kbs --config-file /etc/trustee/kbs.toml; /sbin/triton-kbs-writer; \
                    /sbin/triton-kbs-front";
        let services = crate::supervise::services(Some(spec)).unwrap();
        assert_eq!(services.len(), supervised().count());
        assert_eq!(supervised().count(), SERVICES.len() - 1);
        assert_eq!(services.iter().filter(|s| s.is_front()).count(), 1);
        assert!(crate::supervise::services(Some("/sbin/kbs; /bin/sh")).is_err());
        // The verifier runs once per question. It is never a supervised service.
        assert!(crate::supervise::services(Some(RELVERIFY_BINARY)).is_err());
        // A build that sets the services names only binaries from the table.
        crate::supervise::services(crate::config::CHILD_COMMAND).unwrap();
    }

    /// The initrd gives the service binaries no read bit, so the kernel marks each service as
    /// not dumpable at exec. Every other file keeps its mode.
    #[test]
    fn the_initrd_makes_the_services_execute_only() {
        let list = include_str!("../../image/initramfs.list");
        for (binary, _) in SERVICES {
            let line = list
                .lines()
                .find(|l| l.starts_with(&format!("file {binary} ")))
                .unwrap_or_else(|| panic!("{binary} is not in the initrd"));
            assert!(line.ends_with(" 0111 0 0"), "{line}");
        }
        for line in list.lines().filter(|l| l.starts_with("nod ")) {
            let name = line.split_whitespace().nth(1).unwrap();
            let open = OPEN_DEVICES.iter().any(|d| name == format!("/dev/{d}"));
            assert_eq!(line.contains(" 0666 "), open, "{line}");
        }
    }

    /// Each service binds its own port and no other, and reaches only the ports it calls.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_rules_give_each_port_to_one_service() {
        let all: Vec<_> = SERVICES.iter().map(|(b, u)| (*u, rules(*u, b))).collect();
        for port in [50004, 8080, 8081] {
            let binders = all.iter().filter(|(_, r)| r.bind.contains(&port)).count();
            assert_eq!(binders, 1, "{port}");
        }
        for (user, rules) in &all {
            // No service binds the public port: the key holder passes the bound listener.
            assert!(!rules.bind.contains(&443), "{}", user.name);
            assert_eq!(
                rules.bind.len(),
                usize::from(*user != FRONT && *user != RELVERIFY),
                "{}",
                user.name
            );
            assert_eq!(rules.execute.len(), 1);
        }
        let of = |user: User| &all.iter().find(|(u, _)| *u == user).unwrap().1;
        assert!(of(AS).connect.is_empty() && of(AS).write.is_empty());
        assert_eq!(of(KBS).connect, [50004]);
        assert_eq!(of(WRITER).connect, [8080]);
        assert_eq!(of(FRONT).connect, [8080, 8081]);
        assert!(of(FRONT).read.is_empty() && of(FRONT).write.is_empty());
        // The verifier executes its own binary and reaches nothing else.
        assert_eq!(
            *of(RELVERIFY),
            triton_kbs_sandbox::fence::Rules {
                execute: vec![RELVERIFY_BINARY.into()],
                ..Default::default()
            }
        );
        // No two services write the same tree, and only the AS reads the token key.
        assert_ne!(of(KBS).write, of(WRITER).write);
        let key = Path::new(crate::config::TOKEN_DIR).join(crate::token::KEY_FILE);
        for (user, rules) in &all {
            assert_eq!(rules.read.contains(&key), *user == AS, "{}", user.name);
        }
        assert_eq!(handoff(WRITER), Some("/var/lib/triton-kbs/writer".into()));
        assert!(
            SERVICES
                .iter()
                .all(|(_, u)| handoff(*u).is_some() == (*u == WRITER))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_owned_directory_is_private_and_never_a_link() {
        let dir = std::env::temp_dir().join(format!("confine-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let meta = fs::metadata(&dir).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        own_dir(&dir, "writer", uid, gid).unwrap();
        fs::set_permissions(dir.join("writer"), fs::Permissions::from_mode(0o755)).unwrap();
        own_dir(&dir, "writer", uid, gid).unwrap();
        assert_eq!(
            fs::metadata(dir.join("writer")).unwrap().mode() & 0o7777,
            0o700
        );
        std::os::unix::fs::symlink(dir.join("writer"), dir.join("link")).unwrap();
        assert!(own_dir(&dir, "link", uid, gid).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sysctls_are_written_and_read_back() {
        let dir = std::env::temp_dir().join(format!("confine-sysctl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // A kernel without Yama has no ptrace_scope file.
        fs::create_dir_all(dir.join("fs")).unwrap();
        assert!(matches!(apply_sysctls(&dir), Err(Error::Io(..))));
        fs::create_dir_all(dir.join("kernel/yama")).unwrap();
        apply_sysctls(&dir).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("kernel/yama/ptrace_scope")).unwrap(),
            "3"
        );
        assert_eq!(
            fs::read_to_string(dir.join("fs/suid_dumpable")).unwrap(),
            "0"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_device_nodes_are_locked() {
        let dir = std::env::temp_dir().join(format!("confine-dev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("mapper")).unwrap();
        fs::write(dir.join("mapper/file"), "x").unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("link")).unwrap();
        assert!(lock_devices(&dir).unwrap().is_empty());
        let mode = fs::metadata(dir.join("mapper/file")).unwrap().mode() & 0o777;
        assert_ne!(mode, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_open_or_missing_node_is_not_locked() {
        // /dev/null is open to all, a regular file is no device, and a missing node fails.
        assert!(require_locked(&[Path::new("/dev/null")]).is_err());
        assert!(require_locked(&[Path::new("/proc/self/status")]).is_err());
        assert!(require_locked(&[Path::new("/dev/no-such-node")]).is_err());
        assert!(require_locked(&[]).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_key_devices_cover_the_guest_device_and_the_disk() {
        let keys = key_devices("/dev/vda");
        for want in [
            "/dev/sev-guest",
            "/dev/vda",
            "/dev/mapper/control",
            "/dev/mapper/triton-kbs-integrity",
            "/dev/mapper/triton-kbs-data",
        ] {
            assert!(keys.contains(&PathBuf::from(want)), "{want}");
        }
    }

    #[test]
    fn a_shared_tree_takes_the_group_and_modes() {
        let dir = std::env::temp_dir().join(format!("confine-share-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/f"), "x").unwrap();
        let gid = fs::metadata(&dir).unwrap().gid();
        share_tree(&dir, gid, 0o750, 0o440).unwrap();
        let mode = |p: &str| fs::metadata(dir.join(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode("a"), 0o750);
        assert_eq!(mode("a/b"), 0o750);
        assert_eq!(mode("a/b/f"), 0o440);
        std::os::unix::fs::symlink("/dev/null", dir.join("a/link")).unwrap();
        assert!(share_tree(&dir, gid, 0o750, 0o440).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Without root the drop fails, so a service that cannot change identity never starts.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_drop_without_root_fails() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let status = std::process::Command::new("/bin/true")
            .env_clear()
            .spawn_with_drop(WRITER);
        assert!(status.is_err());
    }

    #[cfg(target_os = "linux")]
    trait SpawnWithDrop {
        fn spawn_with_drop(&mut self, user: User) -> io::Result<std::process::Child>;
    }

    #[cfg(target_os = "linux")]
    impl SpawnWithDrop for std::process::Command {
        fn spawn_with_drop(&mut self, user: User) -> io::Result<std::process::Child> {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: drop_to makes only direct system calls.
            unsafe { self.pre_exec(move || drop_to(user)) }.spawn()
        }
    }
}
