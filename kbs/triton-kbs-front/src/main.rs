//! `triton-kbs-front`: the public TLS server of the KBS VM. The key holder starts it under its
//! own identity with two descriptors: the channel to the key holder and the bound listener.
//! It asks for one leaf for a key it makes here, then serves until it stops. Logs hold no keys.

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};
    use std::sync::Arc;

    use triton_kbs_front::{Error, Result, config, keyd, proxy, sandbox, tls};
    use triton_kbs_ipc::Channel;
    use triton_kbs_sandbox::console;

    fn option(fd: RawFd, name: libc::c_int) -> Result<libc::c_int> {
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
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(Error::Io(format!("descriptor {fd}"), e));
        }
        Ok(value)
    }

    /// Takes a descriptor from the arguments if it is a socket of this domain and type.
    fn take(arg: Option<String>, domain: libc::c_int, kind: libc::c_int) -> Result<OwnedFd> {
        let fd: RawFd = arg.and_then(|a| a.parse().ok()).ok_or(Error::Usage)?;
        if fd < 3 || option(fd, libc::SO_DOMAIN)? != domain || option(fd, libc::SO_TYPE)? != kind {
            return Err(Error::Usage);
        }
        // SAFETY: the key holder passed this open descriptor to this process alone, and FD_CLOEXEC
        // takes one flag argument.
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    /// The bound listener of an argument.
    fn listening(arg: Option<String>) -> Result<std::net::TcpListener> {
        let fd = take(arg, libc::AF_INET, libc::SOCK_STREAM)?;
        if option(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::SO_ACCEPTCONN)? != 1 {
            return Err(Error::Usage);
        }
        Ok(fd.into())
    }

    /// A broken channel ends the process. The key holder starts a new front with a new channel.
    fn stop(e: &Error) {
        console!("triton-kbs-front: stopped: {e}");
        // SAFETY: _exit takes a status and does not return.
        unsafe { libc::_exit(1) }
    }

    /// The leaf names the grant count before the grant. The key holder starts a new front.
    fn after_grant() {
        console!("triton-kbs-front: a handoff grant ends this leaf");
        // SAFETY: _exit takes a status and does not return.
        unsafe { libc::_exit(0) }
    }

    /// The receiver holds the transfer seal's answer. The key holder powers the VM off.
    fn after_accept() {
        console!("triton-kbs-front: the accepted handoff ends this front");
        // SAFETY: _exit takes a status and does not return.
        unsafe { libc::_exit(0) }
    }

    /// The leaf names a grant count that a grant has passed. An answer in flight leaves first.
    fn spent() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            std::thread::spawn(|| {
                std::thread::sleep(triton_kbs_front::handoff::AFTER_GRANT);
                after_grant();
            });
        });
    }

    pub fn run() -> Result<std::convert::Infallible> {
        let mut args = std::env::args().skip(1);
        let channel = take(args.next(), libc::AF_UNIX, libc::SOCK_SEQPACKET)?;
        // An identity has the public listener and the handoff listener. A receiver has the second.
        let first = listening(args.next())?;
        let (public, handoff) = match args.next() {
            Some(arg) if arg == triton_kbs_ipc::RECEIVE_ARG => (None, first),
            second => (Some(first), listening(second)?),
        };
        let receive = public.is_none();
        if args.next().is_some() {
            return Err(Error::Usage);
        }
        // No core dump and no /proc/<pid>/mem for another process of this identity.
        // SAFETY: prctl takes plain integers here.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
        // This is the one thread so far, and each later thread inherits the rules.
        sandbox::fence().map_err(Error::Sandbox)?;

        let keyd = Arc::new(keyd::Client::new(Channel::new(channel), stop)?.on_spent(spent));
        let upstreams = proxy::Upstreams {
            trustee: config::TRUSTEE,
            writer: config::WRITER,
        };
        let front = if receive {
            triton_kbs_front::prepare_receive(keyd, after_accept)?
        } else {
            triton_kbs_front::prepare(keyd, upstreams, after_grant)?
        };
        let io = |e| Error::Io("listener".into(), e);
        let runtime = tokio::runtime::Runtime::new().map_err(|e| Error::Io("runtime".into(), e))?;
        runtime.block_on(async {
            let open = |listener: std::net::TcpListener| {
                listener.set_nonblocking(true)?;
                tokio::net::TcpListener::from_std(listener)
            };
            let public = public.map(open).transpose().map_err(io)?;
            let handoff = open(handoff).map_err(io)?;
            // The leaf is issued and the runtime runs. From here only the calls of a server.
            sandbox::seal().map_err(Error::Sandbox)?;
            if receive {
                console!("triton-kbs-front: serving in receive mode");
            } else {
                console!("triton-kbs-front: serving with a new leaf");
            }
            let limits = tls::Limits::default();
            let handoff = tls::serve(handoff, front.config.clone(), front.handoff, limits);
            match public.zip(front.public) {
                Some((listener, router)) => {
                    let public = tls::serve(listener, front.config, router, limits);
                    tokio::try_join!(public, handoff)?;
                }
                None => handoff.await?,
            }
            Err(Error::Tls("the server stopped".into()))
        })
    }

    pub fn main() {
        // A panic in any task ends the process, so no request runs on a half-broken front.
        std::panic::set_hook(Box::new(|info| {
            let at = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_default();
            console!("triton-kbs-front: stopped: panic at {at}");
            // SAFETY: _exit takes a status and does not return.
            unsafe { libc::_exit(101) }
        }));
        let err = match run() {
            Ok(never) => match never {},
            Err(e) => e,
        };
        console!("triton-kbs-front: stopped: {err}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    triton_kbs_sandbox::console!("triton-kbs-front: the KBS VM runs Linux only");
    std::process::exit(1);
}
