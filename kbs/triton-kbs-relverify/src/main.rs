//! `triton-kbs-relverify`: checks one Sigstore bundle for the key holder and exits. Its one
//! argument is the descriptor of a `SOCK_SEQPACKET` socket. It reads one question from it and
//! writes one answer to it. It enters its sandbox before it reads.

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};

    use triton_kbs_ipc::Channel;
    use triton_kbs_relverify::{answer, sandbox};
    use triton_kbs_sandbox::console;

    fn option(fd: RawFd, name: libc::c_int) -> Option<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes one int into the live local and its length into `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        (rc == 0).then_some(value)
    }

    /// Takes the descriptor from the argument if it is a Unix packet socket.
    fn take(arg: Option<String>) -> Option<(OwnedFd, u32)> {
        let fd: RawFd = arg?.parse().ok()?;
        if fd < 3
            || option(fd, libc::SO_DOMAIN)? != libc::AF_UNIX
            || option(fd, libc::SO_TYPE)? != libc::SOCK_SEQPACKET
        {
            return None;
        }
        // SAFETY: the key holder passed this open descriptor to this process alone.
        Some((unsafe { OwnedFd::from_raw_fd(fd) }, fd as u32))
    }

    pub fn run() -> Result<std::convert::Infallible, String> {
        let mut args = std::env::args().skip(1);
        let (channel, number) =
            take(args.next()).ok_or("usage: triton-kbs-relverify <socket fd>")?;
        if args.next().is_some() {
            return Err("usage: triton-kbs-relverify <socket fd>".into());
        }
        // No core dump and no /proc/<pid>/mem for another process of this identity.
        // SAFETY: prctl takes plain integers here.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
        // The descriptor stays open to the exit: a close-time check would be one more call.
        let channel = std::mem::ManuallyDrop::new(Channel::new(channel));
        sandbox::enter(number).map_err(|e| format!("sandbox: {e}"))?;
        let frame = channel
            .recv()
            .map_err(|e| format!("read the question: {e}"))?
            .ok_or("the key holder closed the socket")?;
        let (id, verdict, why) = answer(&frame);
        if let Some(why) = &why {
            console!("triton-kbs-relverify: refused: {why}");
        }
        channel
            .send(&verdict.encode(id))
            .map_err(|e| format!("write the answer: {e}"))?;
        // The answer is out. The process ends here, with no call besides the exit.
        // SAFETY: _exit takes a status and does not return.
        unsafe { libc::_exit(0) }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    triton_kbs_sandbox::console::panic_hook("triton-kbs-relverify");
    let e = match linux::run() {
        Ok(never) => match never {},
        Err(e) => e,
    };
    triton_kbs_sandbox::console!("triton-kbs-relverify: stopped: {e}");
    // SAFETY: _exit takes a status and does not return.
    unsafe { libc::_exit(1) }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    triton_kbs_sandbox::console!("triton-kbs-relverify: the KBS VM runs Linux only");
    std::process::exit(1);
}
