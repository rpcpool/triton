//! Process hardening and the fatal path. triton-kbs-init never exits: on a fatal error or a
//! panic it logs a reason without key material, syncs, and powers the VM off.

use std::fmt::Display;
use std::io::Write;

use crate::{Error, Result};

/// Disables core dumps for this process and its children, which inherit RLIMIT_CORE.
pub fn harden() -> Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(|e| Error::Io("RLIMIT_CORE".into(), e.into()))?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| Error::Io("PR_SET_DUMPABLE".into(), e.into()))
}

/// Powers off on any panic. The hook logs only the location, never the payload.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map_or_else(|| "unknown location".into(), |l| l.to_string());
        power_off(&format!("panic at {at}"));
    }));
}

/// Logs `reason`, syncs the data disk and powers off. If the kernel refuses, it aborts, so
/// tini exits and the kernel halts the VM.
pub fn power_off(reason: &dyn Display) -> ! {
    let mut stderr = std::io::stderr();
    log(&mut stderr, format_args!("fatal: {reason}; powering off"));
    rustix::fs::sync();
    if let Err(e) = rustix::system::reboot(rustix::system::RebootCommand::PowerOff) {
        log(&mut stderr, format_args!("power off failed: {e}"));
    }
    std::process::abort()
}

/// Writes one log line in one write and ignores write errors, so a broken console cannot stop
/// the power-off.
fn log(out: &mut dyn Write, line: std::fmt::Arguments<'_>) {
    let _ = out.write_all(format!("triton-kbs-init: {line}\n").as_bytes());
}

/// The shutdown signals, registered before any slow or secret-handling step. A signal that
/// arrives during boot waits in the stream instead of killing the process.
pub struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

impl Signals {
    /// Registers SIGTERM and SIGINT. Call it inside a Tokio runtime context.
    pub fn install() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let io = |name: &str| {
            let name = name.to_owned();
            move |e| Error::Io(name, e)
        };
        Ok(Self {
            term: signal(SignalKind::terminate()).map_err(io("SIGTERM"))?,
            int: signal(SignalKind::interrupt()).map_err(io("SIGINT"))?,
        })
    }

    /// Waits for the next shutdown signal and names it.
    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.term.recv() => "SIGTERM",
            _ = self.int.recv() => "SIGINT",
        }
    }
}

/// Runs `on_signal` on a runtime worker when the first shutdown signal arrives. It does not
/// depend on the caller's thread, which may be blocked in a mount or firmware request.
pub fn watch(
    runtime: &tokio::runtime::Handle,
    mut signals: Signals,
    on_signal: impl FnOnce(&'static str) + Send + 'static,
) {
    runtime.spawn(async move { on_signal(signals.recv().await) });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Signals go to the whole test process, so the signal tests run one at a time.
    static SIGNAL_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(5))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(5))
        }
    }

    #[test]
    fn logging_to_a_broken_console_does_not_panic() {
        log(&mut Broken, format_args!("fatal: test"));
        let mut buf = Vec::new();
        log(&mut buf, format_args!("fatal: {}", 1));
        assert_eq!(buf, b"triton-kbs-init: fatal: 1\n");
    }

    #[test]
    fn the_watcher_fires_while_the_caller_is_blocked() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let signals = {
            let _context = runtime.enter();
            Signals::install().unwrap()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        watch(runtime.handle(), signals, move |name| {
            tx.send(name).unwrap()
        });
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT)
            .unwrap();
        // This thread stays blocked, like a stalled boot step; the watcher still runs.
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "SIGINT");
    }

    #[test]
    fn a_signal_before_recv_is_kept() {
        let _serial = SIGNAL_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let got = runtime.block_on(async {
            let mut signals = Signals::install().unwrap();
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), signals.recv()).await
        });
        assert_eq!(got.unwrap(), "SIGTERM");
    }
}
