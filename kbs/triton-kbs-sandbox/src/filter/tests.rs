use super::*;

/// Runs `body` on a new thread, so its filter ends with that thread.
fn on_thread<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(body).join().unwrap()
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// A raw system call. Returns its result, or the negative errno.
fn raw(nr: libc::c_long, a: u64, b: u64, c: u64) -> i64 {
    // SAFETY: each caller passes integers that the kernel checks, and no pointer.
    let rc = unsafe { libc::syscall(nr, a, b, c) };
    if rc < 0 { -i64::from(errno()) } else { rc }
}

fn close(fd: i64) {
    assert!(fd >= 0, "{fd}");
    // SAFETY: the descriptor is new and owned by the caller.
    unsafe { libc::close(fd as i32) };
}

const EPERM: i64 = -(libc::EPERM as i64);

#[test]
fn the_service_filter_refuses_the_dangerous_calls_and_passes_the_rest() {
    on_thread(|| {
        services().unwrap().enter().unwrap();
        assert_eq!(raw(libc::SYS_unshare, 0, 0, 0), EPERM);
        let netlink = libc::AF_NETLINK as u64;
        assert_eq!(
            raw(libc::SYS_socket, netlink, libc::SOCK_RAW as u64, 0),
            EPERM
        );
        let dgram = (libc::SOCK_DGRAM | libc::SOCK_CLOEXEC) as u64;
        assert_eq!(raw(libc::SYS_socket, netlink, dgram, 0), EPERM);
        // The kernel reads the low 32 bits of the domain, and so does the filter.
        assert_eq!(raw(libc::SYS_socket, netlink | 1 << 32, dgram, 0), EPERM);
        assert_eq!(raw(libc::SYS_socket, libc::AF_INET as u64, dgram, 0), EPERM);
        let raw_ip = (libc::SOCK_RAW | libc::SOCK_CLOEXEC) as u64;
        assert_eq!(
            raw(libc::SYS_socket, libc::AF_INET as u64, raw_ip, 0),
            EPERM
        );
        assert_eq!(
            raw(libc::SYS_ptrace, libc::PTRACE_TRACEME as u64, 0, 0),
            EPERM
        );
        // KEYCTL_GET_KEYRING_ID of the session keyring.
        assert_eq!(raw(libc::SYS_keyctl, 0, (-3i64) as u64, 0), EPERM);
        assert_eq!(raw(libc::SYS_clone3, 0, 0, 0), -i64::from(libc::ENOSYS));
        let newns = libc::CLONE_NEWNET as u64 | libc::SIGCHLD as u64;
        assert_eq!(raw(libc::SYS_clone, newns, 0, 0), EPERM);
        // Process creation, process-group/session changes, memfd_create and execveat are refused.
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(raw(libc::SYS_fork, 0, 0, 0), EPERM);
            assert_eq!(raw(libc::SYS_vfork, 0, 0, 0), EPERM);
        }
        assert_eq!(raw(libc::SYS_clone, libc::SIGCHLD as u64, 0, 0), EPERM);
        assert_eq!(
            raw(
                libc::SYS_clone,
                (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64,
                0,
                0
            ),
            EPERM
        );
        assert_eq!(raw(libc::SYS_setsid, 0, 0, 0), EPERM);
        assert_eq!(raw(libc::SYS_setpgid, 0, 0, 0), EPERM);
        assert_eq!(raw(libc::SYS_memfd_create, 0, 0, 0), EPERM);
        assert_eq!(raw(libc::SYS_execveat, 0, 0, 0), EPERM);

        // Ordinary sockets and threads still work.
        let stream = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
        close(raw(libc::SYS_socket, libc::AF_INET as u64, stream, 0));
        close(raw(libc::SYS_socket, libc::AF_UNIX as u64, dgram, 0));
        assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);
    });
}

#[test]
fn a_thread_started_under_a_filter_carries_it() {
    on_thread(|| {
        Filter::deny(&[call(libc::SYS_unshare)], libc::EACCES)
            .unwrap()
            .enter()
            .unwrap();
        let inherited = std::thread::spawn(|| raw(libc::SYS_unshare, 0, 0, 0));
        assert_eq!(inherited.join().unwrap(), -i64::from(libc::EACCES));
    });
    // The filter belongs to its thread and the threads under it: this thread has none.
    assert_ne!(raw(libc::SYS_unshare, 0, 0, 0), -i64::from(libc::EACCES));
}

#[test]
fn conditions_on_one_call_are_alternatives_and_a_bare_entry_covers_all() {
    on_thread(|| {
        let stream = libc::SOCK_STREAM as u64;
        let calls = [
            call(libc::SYS_socket)
                .arg(0, libc::AF_UNIX as u64)
                .masked(1, SOCKET_TYPE, stream),
            call(libc::SYS_socket).arg(0, libc::AF_INET6 as u64),
        ];
        Filter::deny(&calls, libc::EPERM).unwrap().enter().unwrap();
        let cloexec = libc::SOCK_CLOEXEC as u64;
        assert_eq!(
            raw(libc::SYS_socket, libc::AF_UNIX as u64, stream | cloexec, 0),
            EPERM
        );
        assert_eq!(
            raw(libc::SYS_socket, libc::AF_INET6 as u64, stream, 0),
            EPERM
        );
        close(raw(
            libc::SYS_socket,
            libc::AF_UNIX as u64,
            libc::SOCK_DGRAM as u64,
            0,
        ));
        close(raw(libc::SYS_socket, libc::AF_INET as u64, stream, 0));
        let all = [call(libc::SYS_socket).arg(0, 1), call(libc::SYS_socket)];
        Filter::deny(&all, libc::EPERM).unwrap().enter().unwrap();
        assert_eq!(
            raw(libc::SYS_socket, libc::AF_INET as u64, stream, 0),
            EPERM
        );
    });
}

/// The variable that gives the child process of a test its case.
const CASE: &str = "TRITON_KBS_SANDBOX_TEST_CASE";

/// The exit status of a child that ran its case to the end.
const DONE: i32 = 17;

/// The case of this process, when it is the child of a test.
fn case() -> Option<String> {
    std::env::var(CASE).ok()
}

/// Ends a child process with one system call.
fn leave(status: i32) -> ! {
    // SAFETY: _exit takes a status and does not return.
    unsafe { libc::_exit(status) }
}

/// Runs the test `name` in a new process with `case` set and returns how that process ended.
/// A new process holds no lock of this one. The child gets 60 seconds.
fn in_child(name: &str, case: &str) -> std::process::ExitStatus {
    use std::time::{Duration, Instant};
    let test = format!("{}::{name}", module_path!().split_once("::").unwrap().1);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture"])
        .env(CASE, case)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child of {name} did not end");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn an_allow_filter_kills_the_process_at_any_other_call() {
    use std::os::unix::process::ExitStatusExt as _;
    const NAME: &str = "an_allow_filter_kills_the_process_at_any_other_call";
    let filter = Filter::allow(&runtime()).unwrap();
    if let Some(case) = case() {
        // Four numbers are one call and its arguments. Any other case makes the listed calls.
        let call: Vec<u64> = case.split(' ').map(|n| n.parse().unwrap()).collect();
        if filter.enter().is_err() {
            leave(3);
        }
        if let [nr, a, b, c] = call[..] {
            raw(nr as libc::c_long, a, b, c);
            leave(DONE);
        }
        let now = std::time::Instant::now();
        let data = vec![1u8; 1 << 20];
        let _ = raw(libc::SYS_write, 2, data.as_ptr() as u64, 0);
        std::hint::black_box((now.elapsed(), data));
        // A new thread, with either C library: `clone3` answers ENOSYS and `clone` passes.
        if std::thread::spawn(|| 7).join().ok() != Some(7) {
            leave(4);
        }
        leave(DONE);
    }
    // The listed calls pass: a write, memory, the time, and the exit.
    let status = in_child(NAME, "0");
    assert_eq!(status.code(), Some(DONE), "{status:?}");
    for nr in [
        libc::SYS_getppid,
        libc::SYS_execve,
        libc::SYS_openat,
        libc::SYS_fork,
    ] {
        let status = in_child(NAME, &format!("{nr} 0 0 0"));
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{nr}: {status:?}");
    }
    // Executable memory, another process, and a socket that is not TCP over IPv4.
    let exec = (libc::PROT_READ | libc::PROT_EXEC) as u64;
    for (nr, a, b, c) in [
        (libc::SYS_mmap, 0, 4096, exec),
        (libc::SYS_mprotect, 0, 4096, exec),
        (libc::SYS_clone, libc::SIGCHLD as u64, 0, 0),
        (
            libc::SYS_socket,
            libc::AF_UNIX as u64,
            libc::SOCK_STREAM as u64,
            0,
        ),
        (
            libc::SYS_socket,
            libc::AF_INET as u64,
            libc::SOCK_DGRAM as u64,
            0,
        ),
        (libc::SYS_prctl, libc::PR_SET_DUMPABLE as u64, 1, 0),
        (libc::SYS_ioctl, 0, u64::from(libc::TIOCSTI as u32), 0),
    ] {
        let status = in_child(NAME, &format!("{nr} {a} {b} {c}"));
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{nr}: {status:?}");
    }
}

#[test]
fn an_allow_filter_reaches_every_thread_of_the_process() {
    use std::os::unix::process::ExitStatusExt as _;
    const NAME: &str = "an_allow_filter_reaches_every_thread_of_the_process";
    let filter = Filter::allow(&runtime()).unwrap();
    if case().is_some() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || {
            let _ = rx.recv();
            raw(libc::SYS_getppid, 0, 0, 0);
        });
        let _ = filter.enter_all_threads();
        let _ = tx.send(());
        let _ = other.join();
        leave(DONE);
    }
    let status = in_child(NAME, "0");
    assert_eq!(status.signal(), Some(libc::SIGSYS), "{status:?}");
}

#[test]
fn the_lists_name_each_call_they_must() {
    let has = |calls: &[Call], nr| calls.iter().any(|c| c.nr == nr);
    let dangerous = dangerous();
    for nr in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_unshare,
        libc::SYS_setns,
    ] {
        assert!(has(&dangerous, nr), "{nr}");
    }
    let runtime = runtime();
    for nr in dangerous
        .iter()
        .map(|c| c.nr)
        .filter(|nr| *nr != libc::SYS_clone)
    {
        assert!(nr == libc::SYS_socket || !has(&runtime, nr), "{nr}");
    }
    for nr in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_openat,
        libc::SYS_bind,
    ] {
        assert!(!has(&runtime, nr), "{nr}");
    }
}
