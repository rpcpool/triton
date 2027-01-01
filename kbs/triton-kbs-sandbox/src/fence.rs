//! Landlock: the files and TCP ports that a process may use. A fence denies every other file
//! access, every other TCP bind and every other TCP connect, for the process and its children.
//!
//! The required ABI is 4 (Linux 6.7), the first with TCP port rules. On an older kernel, or one
//! without Landlock, [`Rules::build`] fails and the caller does not start. From ABI 5 the fence
//! also denies ioctl on device files that the process opens. From ABI 6 it also denies signals
//! and abstract Unix socket connections to processes outside the fence.

use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use landlock::{
    ABI, Access as _, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible as _, NetPort,
    PathBeneath, Ruleset, RulesetAttr as _, RulesetCreatedAttr as _, Scope, path_beneath_rules,
};

use crate::{Error, Result};

/// The lowest Landlock ABI that a fence accepts.
/// Release VM images run Linux 6.18 and require ABI 6 (device ioctl, signal, and abstract Unix
/// socket scoping). Dev and host test builds accept ABI 4 (Linux 6.7+, e.g. Ubuntu 24.04 Linux
/// 6.8) and apply ABI 5/6 restrictions best-effort when supported by the running kernel.
pub const REQUIRED_ABI: i32 = if option_env!("TRITON_KBS_RELEASE").is_some() {
    6
} else {
    4
};

/// What one process may reach. Every list may be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// Files that the process may execute. The kernel opens a program for reading when it
    /// starts it, so the rule also grants the read; the file mode is what keeps a program unread.
    pub execute: Vec<PathBuf>,
    /// Files it may read, and directories whose whole tree it may list and read.
    pub read: Vec<PathBuf>,
    /// Directories in whose tree it may also write, create and remove files and directories.
    pub write: Vec<PathBuf>,
    /// TCP ports it may bind.
    pub bind: Vec<u16>,
    /// TCP ports it may connect to.
    pub connect: Vec<u16>,
}

/// A built rule set that no process has entered yet.
#[derive(Debug)]
pub struct Fence {
    ruleset: OwnedFd,
}

/// The Landlock ABI of the running kernel. An error means the kernel has no Landlock.
pub fn abi() -> io::Result<i32> {
    const VERSION: libc::c_ulong = 1;
    let null = std::ptr::null::<libc::c_void>();
    // SAFETY: with the version flag the kernel reads no attribute and takes a null pointer.
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, null, 0usize, VERSION) };
    if abi < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(abi as i32)
}

fn read_access() -> BitFlags<AccessFs> {
    AccessFs::ReadFile | AccessFs::ReadDir
}

fn write_access() -> BitFlags<AccessFs> {
    read_access()
        | AccessFs::WriteFile
        | AccessFs::Truncate
        | AccessFs::MakeReg
        | AccessFs::MakeDir
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
}

impl Rules {
    /// Builds the rule set. Every path must exist: a rule names the file itself, so a path that
    /// appears later is outside the fence.
    pub fn build(&self) -> Result<Fence> {
        self.build_with(&[])
    }

    /// Builds the rule set with `write_dirs` added to the write set. A process that holds a
    /// directory only as a descriptor names it this way.
    pub fn build_with(&self, write_dirs: &[BorrowedFd<'_>]) -> Result<Fence> {
        self.build_with_abi(write_dirs, REQUIRED_ABI)
    }

    /// Builds the rule set requiring at least `required_abi` from the kernel.
    pub fn build_with_abi(
        &self,
        write_dirs: &[BorrowedFd<'_>],
        required_abi: i32,
    ) -> Result<Fence> {
        let abi = abi().map_err(|e| Error::Landlock(format!("no Landlock: {e}")))?;
        if abi < required_abi {
            return Err(Error::OldAbi(abi, required_abi));
        }
        let err = |e: &dyn std::fmt::Display| Error::Landlock(e.to_string());
        // Every right up to the required ABI must take. In release builds (ABI 6) all V6
        // filesystem and scope restrictions are hard requirements; on older dev kernels (ABI 4+)
        // V5/V6 rights apply best-effort when supported.
        let ruleset = if required_abi >= 6 {
            Ruleset::default()
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessFs::from_all(ABI::V6))
                .and_then(|r| r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp))
                .and_then(|r| r.scope(Scope::from_all(ABI::V6)))
                .map_err(|e| err(&e))?
        } else {
            Ruleset::default()
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessFs::from_all(ABI::V4))
                .and_then(|r| r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp))
                .map_err(|e| err(&e))?
                .set_compatibility(CompatLevel::BestEffort)
                .handle_access(AccessFs::from_all(ABI::V6))
                .and_then(|r| r.scope(Scope::from_all(ABI::V6)))
                .map_err(|e| err(&e))?
                .set_compatibility(CompatLevel::HardRequirement)
        };
        let mut created = ruleset.create().map_err(|e| err(&e))?;
        for (paths, access) in [
            (&self.execute, AccessFs::Execute | AccessFs::ReadFile),
            (&self.read, read_access()),
            (&self.write, write_access()),
        ] {
            for path in paths {
                // An open failure is an error here; the helper alone would skip the path.
                std::fs::metadata(path)
                    .map_err(|e| Error::Landlock(format!("{}: {e}", path.display())))?;
                created = created
                    .add_rules(path_beneath_rules([path], access))
                    .map_err(|e| err(&e))?;
            }
        }
        for dir in write_dirs {
            created = created
                .add_rule(PathBeneath::new(dir, write_access()))
                .map_err(|e| err(&e))?;
        }
        for (ports, access) in [
            (&self.bind, AccessNet::BindTcp),
            (&self.connect, AccessNet::ConnectTcp),
        ] {
            for port in ports {
                created = created
                    .add_rule(NetPort::new(*port, access))
                    .map_err(|e| err(&e))?;
            }
        }
        let ruleset: Option<OwnedFd> = created.into();
        ruleset
            .map(|ruleset| Fence { ruleset })
            .ok_or_else(|| Error::Landlock("the kernel made no rule set".into()))
    }
}

impl Fence {
    /// Confines the calling thread, and every thread and process that it starts later, for good.
    /// It makes two direct system calls, so it may run between fork and exec.
    pub fn enter(&self) -> io::Result<()> {
        const ZERO: libc::c_ulong = 0;
        const ONE: libc::c_ulong = 1;
        // SAFETY: both calls take plain integers and a descriptor that this fence owns.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ONE, ZERO, ZERO, ZERO) != 0
                || libc::syscall(
                    libc::SYS_landlock_restrict_self,
                    self.ruleset.as_raw_fd(),
                    0u32,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
