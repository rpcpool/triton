//! seccomp: the system calls that a process may make. A deny filter refuses the listed calls
//! with an errno and passes every other call. An allow filter passes the listed calls and
//! kills the process at any other call. A filter stays for the life of the thread, and every
//! thread and process that the thread starts later carries it.

use std::collections::BTreeMap;
use std::io;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::{Error, Result};

/// One system call, limited to the argument values of `when`. Without a condition it is every
/// call of that number. A condition reads the low 32 bits of an argument, as the kernel does for
/// each argument that this crate checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    nr: libc::c_long,
    when: Vec<(u8, u64, u64)>,
}

/// Every call of the system call `nr`.
pub fn call(nr: libc::c_long) -> Call {
    Call {
        nr,
        when: Vec::new(),
    }
}

impl Call {
    /// Only calls whose argument `index` equals `value`.
    pub fn arg(self, index: u8, value: u64) -> Self {
        self.masked(index, u64::from(u32::MAX), value)
    }

    /// Only calls whose argument `index` equals `value` under `mask`.
    pub fn masked(mut self, index: u8, mask: u64, value: u64) -> Self {
        self.when.push((index, mask, value));
        self
    }

    fn rule(&self) -> Result<Option<SeccompRule>> {
        if self.when.is_empty() {
            return Ok(None);
        }
        let conditions = self
            .when
            .iter()
            .map(|(index, mask, value)| {
                SeccompCondition::new(
                    *index,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(*mask),
                    *value,
                )
            })
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(seccomp)?;
        SeccompRule::new(conditions).map(Some).map_err(seccomp)
    }
}

fn seccomp(e: impl std::fmt::Display) -> Error {
    Error::Seccomp(e.to_string())
}

/// One compiled filter that no thread has entered yet.
#[derive(Debug, Clone)]
pub struct Filter {
    programs: Vec<BpfProgram>,
}

fn program(calls: &[Call], matched: SeccompAction, other: SeccompAction) -> Result<BpfProgram> {
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(seccomp)?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let mut whole: Vec<i64> = Vec::new();
    for call in calls {
        let nr = call.nr;
        match call.rule()? {
            Some(rule) => rules.entry(nr).or_default().push(rule),
            None => whole.push(nr),
        }
    }
    // A call listed without a condition matches whatever its other entries say.
    for nr in whole {
        rules.insert(nr, Vec::new());
    }
    SeccompFilter::new(rules, other, matched, arch)
        .and_then(BpfProgram::try_from)
        .map_err(seccomp)
}

impl Filter {
    /// Refuses `calls` with `errno` and passes every other call.
    pub fn deny(calls: &[Call], errno: i32) -> Result<Self> {
        let refuse = SeccompAction::Errno(errno.unsigned_abs());
        Ok(Self {
            programs: vec![program(calls, refuse, SeccompAction::Allow)?],
        })
    }

    /// Passes `calls` and kills the process at any other call. It answers `clone3` with
    /// `ENOSYS`, as [`services`] does, so a new thread comes from `clone`.
    pub fn allow(calls: &[Call]) -> Result<Self> {
        let mut calls = calls.to_vec();
        calls.push(clone3());
        let pass = SeccompAction::Allow;
        let kill = SeccompAction::KillProcess;
        Ok(Self::deny(&[clone3()], libc::ENOSYS)?.and(Self {
            programs: vec![program(&calls, pass, kill)?],
        }))
    }

    /// Both filters. The kernel takes the stricter answer of the two for each call.
    pub fn and(mut self, other: Self) -> Self {
        self.programs.extend(other.programs);
        self
    }

    /// Confines the calling thread. It makes direct system calls only, so it may run between
    /// fork and exec.
    pub fn enter(&self) -> io::Result<()> {
        self.install(0)
    }

    /// Confines every thread of the process at once.
    pub fn enter_all_threads(&self) -> io::Result<()> {
        self.install(libc::SECCOMP_FILTER_FLAG_TSYNC)
    }

    fn install(&self, flags: libc::c_ulong) -> io::Result<()> {
        const ZERO: libc::c_ulong = 0;
        const ONE: libc::c_ulong = 1;
        for program in &self.programs {
            let len = u16::try_from(program.len())
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            let prog = libc::sock_fprog {
                len,
                filter: program.as_ptr().cast_mut().cast(),
            };
            // SAFETY: the kernel copies `len` instructions from the live program and keeps no
            // pointer. Both calls take plain integers besides.
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ONE, ZERO, ZERO, ZERO) != 0
                    || libc::syscall(
                        libc::SYS_seccomp,
                        libc::SECCOMP_SET_MODE_FILTER,
                        flags,
                        &raw const prog,
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

/// The calls that no process of the VM makes after its start: other processes' memory, mounts,
/// kernel code and keys, namespaces, and raw, packet and netlink sockets.
pub fn dangerous() -> Vec<Call> {
    let mut calls: Vec<Call> = [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_process_madvise,
        libc::SYS_kcmp,
        libc::SYS_pidfd_getfd,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_open_by_handle_at,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_unshare,
        libc::SYS_setns,
    ]
    .into_iter()
    .map(call)
    .collect();
    // A new process or thread in a new namespace.
    for flag in [
        libc::CLONE_NEWNS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
        libc::CLONE_NEWTIME,
    ] {
        let flag = flag as u64;
        calls.push(call(libc::SYS_clone).masked(0, flag, flag));
    }
    for domain in [libc::AF_NETLINK, libc::AF_PACKET] {
        calls.push(call(libc::SYS_socket).arg(0, domain as u64));
    }
    calls.push(call(libc::SYS_socket).masked(1, SOCKET_TYPE, libc::SOCK_RAW as u64));
    calls
}

/// The bits of the socket type argument that hold the type. The rest are flags.
pub const SOCKET_TYPE: u64 = 0xf;

/// `clone3` passes its flags in memory, where no filter can read them.
fn clone3() -> Call {
    call(libc::SYS_clone3)
}

/// A datagram socket over IPv4 or IPv6. Landlock has no rule for UDP ports, so the services,
/// which use TCP alone, get no such socket.
pub fn datagram() -> Vec<Call> {
    [libc::AF_INET, libc::AF_INET6]
        .into_iter()
        .map(|domain| {
            call(libc::SYS_socket).arg(0, domain as u64).masked(
                1,
                SOCKET_TYPE,
                libc::SOCK_DGRAM as u64,
            )
        })
        .collect()
}

/// The filter of every service. It refuses [`dangerous`] and [`datagram`] with `EPERM`. It
/// answers `clone3` with `ENOSYS`, so the C library falls back to `clone`, whose flags a filter
/// can read.
pub fn services() -> Result<Filter> {
    let mut calls = dangerous();
    calls.extend(datagram());
    Ok(Filter::deny(&calls, libc::EPERM)?.and(Filter::deny(&[clone3()], libc::ENOSYS)?))
}

/// The calls of a running tokio server on loopback sockets that it already holds: I/O on open
/// descriptors, memory without execute permission, new threads, time, and the exit.
pub fn runtime() -> Vec<Call> {
    let mut calls: Vec<Call> = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_accept4,
        libc::SYS_connect,
        libc::SYS_shutdown,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_epoll_ctl,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_getrandom,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
    .into_iter()
    .map(call)
    .collect();
    #[cfg(target_arch = "x86_64")]
    calls.extend([libc::SYS_epoll_wait, libc::SYS_time].map(call));
    // Memory that is never executable.
    let exec = libc::PROT_EXEC as u64;
    calls.push(call(libc::SYS_mmap).masked(2, exec, 0));
    calls.push(call(libc::SYS_mprotect).masked(2, exec, 0));
    // A new thread of this process, never a new process.
    let thread = (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u64;
    calls.push(call(libc::SYS_clone).masked(0, thread, thread));
    calls.push(call(libc::SYS_prctl).arg(0, libc::PR_SET_NAME as u64));
    for command in [
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
        libc::F_DUPFD_CLOEXEC,
    ] {
        calls.push(call(libc::SYS_fcntl).arg(1, command as u64));
    }
    calls.push(call(libc::SYS_ioctl).arg(1, u64::from(libc::FIONBIO as u32)));
    // A new TCP socket over IPv4, for the connections to the loopback services.
    calls.push(call(libc::SYS_socket).arg(0, libc::AF_INET as u64).masked(
        1,
        SOCKET_TYPE,
        libc::SOCK_STREAM as u64,
    ));
    calls
}

/// The calls of the one-run release verifier after its start: packets on the socket `channel`
/// that it was given, memory without execute permission, time, random bytes, and the exit.
/// It opens no file, makes no socket and starts no thread.
pub fn verifier(channel: u32) -> Vec<Call> {
    let mut calls: Vec<Call> = [
        libc::SYS_close,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_getrandom,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
    .into_iter()
    .map(call)
    .collect();
    #[cfg(target_arch = "x86_64")]
    calls.push(call(libc::SYS_time));
    let exec = libc::PROT_EXEC as u64;
    calls.push(call(libc::SYS_mmap).masked(2, exec, 0));
    calls.push(call(libc::SYS_mprotect).masked(2, exec, 0));
    // The question and the answer on the channel; the refusal reason on the standard error.
    let channel = u64::from(channel);
    for nr in [libc::SYS_recvfrom, libc::SYS_sendto, libc::SYS_write] {
        calls.push(call(nr).arg(0, channel));
    }
    calls.push(call(libc::SYS_write).arg(0, 2));
    calls.push(call(libc::SYS_writev).arg(0, 2));
    calls
}

#[cfg(test)]
mod tests;
