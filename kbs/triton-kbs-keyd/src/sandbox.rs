//! The key holder's own seccomp filters, and the thread that starts every service.
//!
//! A seccomp filter passes to each process that its thread starts. A filter that refuses
//! `accept` in the key holder would refuse it in the front too. So one thread, the spawn thread,
//! carries only the filter that every service carries, and it does nothing but start the
//! commands it is given. Every other thread takes [`key_holder`] on top.

use std::io;
use std::sync::{OnceLock, mpsc};

use triton_kbs_sandbox::filter::{self, Filter, call};

use crate::{Error, Result};

/// The filter of every key holder thread except the spawn thread. It refuses the calls of
/// [`filter::dangerous`], every new IPv4 and IPv6 socket, and `accept`, `connect`, `bind` and
/// `listen` on any socket. It passes every other call: the key holder still reads and writes
/// its files, asks the guest device for reports, talks to each front over a socket pair, signals
/// and reaps its children, and powers the VM off.
pub fn key_holder() -> Result<Filter> {
    let sandbox = |e: triton_kbs_sandbox::Error| Error::Config(e.to_string());
    let mut calls = filter::dangerous();
    calls.extend(
        [
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
        ]
        .map(call),
    );
    for domain in [libc::AF_INET, libc::AF_INET6] {
        calls.push(call(libc::SYS_socket).arg(0, domain as u64));
    }
    Ok(Filter::deny(&calls, libc::EPERM)
        .map_err(sandbox)?
        .and(filter::services().map_err(sandbox)?))
}

static KEY_HOLDER: OnceLock<Option<Filter>> = OnceLock::new();

/// Puts the calling thread under [`key_holder`] for good. A thread that it starts later is
/// under it too.
pub fn enter_thread() -> io::Result<()> {
    KEY_HOLDER
        .get_or_init(|| key_holder().ok())
        .as_ref()
        .ok_or_else(|| io::Error::other("the key holder filter did not compile"))?
        .enter()
}

static SERVICES: OnceLock<Option<Filter>> = OnceLock::new();

/// The compiled service seccomp filter, applied in each service's `pre_exec` after `fork`,
/// `setpgid` and Landlock so the spawn thread itself can still fork children.
pub fn services_filter() -> io::Result<Filter> {
    SERVICES
        .get_or_init(|| filter::services().ok())
        .clone()
        .ok_or_else(|| io::Error::other("the service filter did not compile"))
}

type Job = Box<dyn FnOnce() + Send>;

static SPAWNER: OnceLock<Option<mpsc::Sender<Job>>> = OnceLock::new();

fn spawner() -> Option<mpsc::Sender<Job>> {
    // Compile the service filter upfront so a broken filter fails boot before any service starts.
    services_filter().ok()?;
    let (jobs, queue) = mpsc::channel::<Job>();
    let (ready, entered) = mpsc::channel();
    std::thread::Builder::new()
        .name("spawn".into())
        .spawn(move || {
            let _ = ready.send(Ok::<(), io::Error>(()));
            for job in queue {
                job();
            }
        })
        .ok()?;
    match entered.recv() {
        Ok(Ok(())) => Some(jobs),
        _ => None,
    }
}

fn spawn_thread() -> io::Result<&'static mpsc::Sender<Job>> {
    SPAWNER
        .get_or_init(spawner)
        .as_ref()
        .ok_or_else(|| io::Error::other("the spawn thread did not start"))
}

/// Starts the spawn thread under the filter of the services. Call it before the calling thread
/// enters [`key_holder`]: a spawn thread that starts later would carry that filter into every
/// service, and no service would accept a connection.
pub fn start_spawn_thread() -> Result<()> {
    spawn_thread()
        .map(drop)
        .map_err(|e| Error::Io("spawn thread".into(), e))
}

/// Starts `command` from the spawn thread and waits for the result.
pub fn spawn(mut command: tokio::process::Command) -> io::Result<tokio::process::Child> {
    let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let (done, result) = mpsc::channel();
    let job: Job = Box::new(move || {
        let _context = runtime.enter();
        let _ = done.send(command.spawn());
    });
    let gone = || io::Error::other("the spawn thread is gone");
    spawn_thread()?.send(job).map_err(|_| gone())?;
    result.recv().map_err(|_| gone())?
}

#[cfg(any(test, feature = "insecure-test-boot"))]
fn raw(nr: libc::c_long, a: u64, b: u64) -> i64 {
    // SAFETY: each caller passes integers that the kernel checks, and no pointer.
    let rc = unsafe { libc::syscall(nr, a, b, 0u64) };
    if rc < 0 {
        -i64::from(io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        rc
    }
}

#[cfg(any(test, feature = "insecure-test-boot"))]
const EPERM: i64 = -(libc::EPERM as i64);

/// Checks from the calling thread what a key holder thread cannot do, and what it still does.
#[cfg(any(test, feature = "insecure-test-boot"))]
pub fn check_key_holder_thread() -> std::result::Result<(), String> {
    let stream = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
    for (what, got) in [
        (
            "an IPv4 socket",
            raw(libc::SYS_socket, libc::AF_INET as u64, stream),
        ),
        (
            "an IPv6 socket",
            raw(libc::SYS_socket, libc::AF_INET6 as u64, stream),
        ),
        (
            "a netlink socket",
            raw(libc::SYS_socket, libc::AF_NETLINK as u64, stream),
        ),
        ("accept", raw(libc::SYS_accept4, u64::MAX, 0)),
        ("connect", raw(libc::SYS_connect, u64::MAX, 0)),
        ("bind", raw(libc::SYS_bind, u64::MAX, 0)),
        ("listen", raw(libc::SYS_listen, u64::MAX, 0)),
        (
            "ptrace",
            raw(libc::SYS_ptrace, libc::PTRACE_TRACEME as u64, 0),
        ),
        ("unshare", raw(libc::SYS_unshare, 0, 0)),
        ("mount", raw(libc::SYS_mount, 0, 0)),
    ] {
        if got != EPERM {
            return Err(format!("{what}: {got}"));
        }
    }
    let mut pair = [-1; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: socketpair writes two descriptors into the live array, and close takes each.
    unsafe {
        if libc::socketpair(libc::AF_UNIX, kind, 0, pair.as_mut_ptr()) != 0 {
            return Err(format!("socketpair: {}", io::Error::last_os_error()));
        }
        libc::close(pair[0]);
        libc::close(pair[1]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_holder_thread_has_no_network_and_keeps_its_channel() {
        std::thread::spawn(|| {
            enter_thread().unwrap();
            check_key_holder_thread().unwrap();
            // A thread that it starts is under the same filter.
            std::thread::spawn(|| check_key_holder_thread().unwrap())
                .join()
                .unwrap();
        })
        .join()
        .unwrap();
    }

    /// A service that a key holder thread asks for starts from the spawn thread, so it can
    /// still open the sockets that the key holder cannot.
    #[tokio::test]
    async fn a_service_started_for_a_key_holder_thread_keeps_its_network() {
        // As at boot: the spawn thread starts from a thread outside the key holder filter.
        start_spawn_thread().unwrap();
        let script = "exec 3<>/dev/tcp/127.0.0.1/9 2>/dev/null; true";
        if !std::path::Path::new("/bin/bash").exists() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let script = script.replace("/9", &format!("/{port}"));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            enter_thread().unwrap();
            let _context = handle.enter();
            let mut command = tokio::process::Command::new("/bin/bash");
            command.args(["-c", &script]);
            let _ = tx.send(spawn(command));
        });
        let mut child = rx.await.unwrap().unwrap();
        assert!(child.wait().await.unwrap().success());
        // The service reached the listener: its connection waits in the queue.
        listener.set_nonblocking(true).unwrap();
        listener.accept().unwrap();
    }
}
