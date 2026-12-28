//! QEMU supervision. The signal handlers exist before QEMU starts. SIGTERM and SIGINT go to
//! QEMU. The guest console passes through to stdout, and the launcher reads it to tell a clean
//! power-off from a panic, because QEMU exits 0 for both under `-no-reboot`.

use std::os::unix::process::ExitStatusExt as _;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use std::io::Write as _;

use tokio::io::AsyncReadExt as _;
use tokio::process::{Child, ChildStdout, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::{Result, err, log};

/// The reported TCB changed. The launcher fetched and cached the new VCEK before it stopped QEMU.
pub const EXIT_TCB_CHANGED: u8 = 75;
/// QEMU exited 0, but the console shows no clean power-off, or shows a panic or a fatal init error.
pub const EXIT_GUEST_FAILED: u8 = 70;
/// The time QEMU gets to exit after SIGTERM before SIGKILL.
pub const GRACE: Duration = Duration::from_secs(30);

/// Console lines that mean the guest failed, even when QEMU then exits 0.
const FAILURE_MARKERS: [&str; 5] = [
    "Kernel panic",
    "Attempted to kill init",
    "reboot: Restarting system",
    "triton-kbs-keyd: fatal:",
    "triton-kbs-keyd: power off failed",
];
/// The last line of a handoff receiver that accepted an identity. The VM starts again from its
/// disk and serves the identity.
const ACCEPTED: &str =
    "triton-kbs-keyd: fatal: shutdown requested by the accepted handoff; powering off";
/// The kernel's last line on a clean power-off.
const POWER_DOWN: &str = "reboot: Power down";

/// What the guest console showed.
#[derive(Debug, Default)]
pub struct Console {
    line: Vec<u8>,
    pub powered_off: bool,
    pub accepted: bool,
    pub failure: Option<String>,
}

impl Console {
    pub fn feed(&mut self, data: &[u8]) {
        for &b in data {
            if b == b'\n' {
                self.end_line();
            } else if self.line.len() < 4096 {
                self.line.push(b);
            }
        }
    }

    pub fn finish(&mut self) {
        if !self.line.is_empty() {
            self.end_line();
        }
    }

    fn end_line(&mut self) {
        let line = String::from_utf8_lossy(&self.line);
        let line = line.trim_end_matches('\r');
        if line == ACCEPTED {
            self.accepted = true;
        } else if self.failure.is_none() && FAILURE_MARKERS.iter().any(|m| line.contains(m)) {
            self.failure = Some(line.to_owned());
        }
        if line.contains(POWER_DOWN) {
            self.powered_off = true;
        }
        self.line.clear();
    }
}

/// Maps how QEMU ended to the launcher's exit code, with the reason to log.
pub fn exit_code(status: ExitStatus, forwarded: Option<i32>, console: &Console) -> (u8, String) {
    if let Some(sig) = forwarded {
        return (
            128 + sig as u8,
            format!("QEMU stopped after signal {sig}: {status}"),
        );
    }
    if let Some(sig) = status.signal() {
        return (128 + sig as u8, format!("QEMU killed by signal {sig}"));
    }
    match status.code() {
        Some(0) => match (&console.failure, console.powered_off) {
            (Some(line), _) => (
                EXIT_GUEST_FAILED,
                format!("QEMU exited 0 after a guest failure: {line}"),
            ),
            (None, false) => (
                EXIT_GUEST_FAILED,
                "QEMU exited 0 without a clean guest power-off".into(),
            ),
            (None, true) if console.accepted => (0, "the receiver accepted the handoff".into()),
            (None, true) => (0, "the guest powered off".into()),
        },
        // 75 stays reserved for a TCB change.
        Some(n) if n as u8 == EXIT_TCB_CHANGED => (1, format!("QEMU exited {n}")),
        Some(n) => ((n as u8).max(1), format!("QEMU exited {n}")),
        None => (1, format!("QEMU ended: {status}")),
    }
}

/// What the periodic check decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    Continue,
    /// Stop QEMU and exit with this code.
    Stop(u8),
}

/// A check that runs every interval while QEMU runs, such as the TCB check.
pub trait Monitor: Send + 'static {
    fn check(&mut self) -> impl Future<Output = Result<Check>> + Send;
}

/// No periodic check.
pub struct Idle;

impl Monitor for Idle {
    async fn check(&mut self) -> Result<Check> {
        Ok(Check::Continue)
    }
}

enum End {
    Exited(u8),
    Stop(u8),
    Failed(crate::Error),
}

/// Runs QEMU with its console on stdout and returns the launcher's exit code. It runs QEMU again
/// after an accepted handoff. A [`Check::Stop`] or a monitor error stops and reaps QEMU first.
pub async fn supervise<M: Monitor>(
    argv: &[String],
    monitor: Option<(Duration, M)>,
    grace: Duration,
) -> Result<u8> {
    let mut term = signal(SignalKind::terminate()).map_err(|e| err!("SIGTERM handler: {e}"))?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| err!("SIGINT handler: {e}"))?;
    let (program, args) = argv.split_first().ok_or_else(|| err!("no QEMU argv"))?;
    let start = || {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| err!("start {program}: {e}"))?;
        let pid = child.id().ok_or_else(|| err!("QEMU has no pid"))? as libc::pid_t;
        let console = tokio::spawn(pump(child.stdout.take().expect("piped stdout")));
        Ok::<_, crate::Error>((child, pid, console))
    };
    let (mut child, mut pid, mut console) = start()?;

    let (tx, mut rx) = mpsc::channel(1);
    let mut watching = monitor.is_some();
    let watcher = monitor.map(|(every, mut m)| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                match m.check().await {
                    Ok(Check::Continue) => {}
                    other => {
                        let _ = tx.send(other).await;
                        return;
                    }
                }
            }
        })
    });

    let mut forwarded = None;
    let mut kill_at: Option<Instant> = None;
    let end = loop {
        tokio::select! {
            status = child.wait() => {
                let status = match status {
                    Ok(status) => status,
                    Err(e) => break End::Failed(err!("wait for QEMU: {e}")),
                };
                let seen = finish(&mut console).await;
                let (code, why) = exit_code(status, forwarded, &seen);
                if code != 0 || !seen.accepted {
                    log(format!("{why}; exit {code}"));
                    break End::Exited(code);
                }
                log(format!("{why}; starting the VM again from its disk"));
                match start() {
                    Ok(next) => (child, pid, console) = next,
                    // No QEMU runs and its console ended, so there is nothing to stop.
                    Err(e) => {
                        if let Some(w) = &watcher {
                            w.abort();
                        }
                        return Err(e);
                    }
                }
            }
            _ = term.recv() => {
                forward(pid, libc::SIGTERM, "SIGTERM");
                forwarded.get_or_insert(libc::SIGTERM);
                kill_at.get_or_insert(Instant::now() + grace);
                // A signal-driven stop wins: monitor results no longer change the exit code.
                if let Some(w) = &watcher {
                    w.abort();
                }
                watching = false;
            }
            _ = int.recv() => {
                forward(pid, libc::SIGINT, "SIGINT");
                forwarded.get_or_insert(libc::SIGINT);
                kill_at.get_or_insert(Instant::now() + grace);
                // A signal-driven stop wins: monitor results no longer change the exit code.
                if let Some(w) = &watcher {
                    w.abort();
                }
                watching = false;
            }
            _ = tokio::time::sleep_until(kill_at.unwrap_or_else(Instant::now)), if kill_at.is_some() => {
                log("QEMU outlived the grace period; killing it");
                let _ = child.start_kill();
                kill_at = None;
            }
            msg = rx.recv(), if watching && forwarded.is_none() => match msg {
                Some(Ok(Check::Stop(code))) => break End::Stop(code),
                Some(Err(e)) => break End::Failed(e),
                Some(Ok(Check::Continue)) | None => watching = false,
            },
        }
    };
    if let Some(w) = watcher {
        w.abort();
    }
    match end {
        End::Exited(code) => Ok(code),
        End::Stop(code) => {
            stop(&mut child, pid, grace).await;
            finish(&mut console).await;
            Ok(code)
        }
        End::Failed(e) => {
            stop(&mut child, pid, grace).await;
            finish(&mut console).await;
            Err(e)
        }
    }
}

fn forward(pid: libc::pid_t, sig: libc::c_int, name: &str) {
    log(format!("{name}: forwarding to QEMU"));
    // SAFETY: kill(2) on our own unreaped child.
    unsafe { libc::kill(pid, sig) };
}

/// Sends SIGTERM to a running QEMU, waits `grace`, then kills it. QEMU is reaped either way.
async fn stop(child: &mut Child, pid: libc::pid_t, grace: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    log("stopping QEMU");
    // SAFETY: kill(2) on our own unreaped child.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    if tokio::time::timeout(grace, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
}

/// Reads the console from QEMU and parses it. A detached thread forwards it to stdout through a
/// bounded queue, so a stalled stdout drops output instead of blocking the parse, QEMU or exit.
async fn pump(mut out: ChildStdout) -> Console {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(256);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let mut stdout = std::io::stdout();
        for chunk in rx {
            if stdout
                .write_all(&chunk)
                .and_then(|()| stdout.flush())
                .is_err()
            {
                // A closed stdout: keep draining so the sender never blocks.
                continue;
            }
        }
        let _ = done_tx.send(());
    });
    let mut console = Console::default();
    let mut dropped = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match out.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        console.feed(&buf[..n]);
        if tx.try_send(buf[..n].to_vec()).is_err() {
            dropped += n;
        }
    }
    console.finish();
    drop(tx);
    if dropped > 0 {
        log(format!(
            "stdout stalled; {dropped} console bytes not forwarded"
        ));
    }
    // Lets the writer drain, but never waits on a blocked stdout for long.
    let _ = tokio::time::timeout(Duration::from_secs(2), done_rx).await;
    console
}

async fn finish(pump: &mut tokio::task::JoinHandle<Console>) -> Console {
    match tokio::time::timeout(Duration::from_secs(5), pump).await {
        Ok(Ok(console)) => console,
        _ => Console::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn sh(script: &str) -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), script.into()]
    }

    fn status(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    fn console(text: &str) -> Console {
        let mut c = Console::default();
        c.feed(text.as_bytes());
        c.finish();
        c
    }

    #[test]
    fn exit_codes() {
        let clean = console("[    1.0] reboot: Power down\r\n");
        assert_eq!(exit_code(status(0), None, &clean).0, 0);
        let panic = console("Kernel panic - not syncing: x\nreboot: Restarting system\n");
        assert_eq!(exit_code(status(0), None, &panic).0, EXIT_GUEST_FAILED);
        let fatal = console("triton-kbs-keyd: fatal: no disk; powering off\nreboot: Power down\n");
        assert_eq!(exit_code(status(0), None, &fatal).0, EXIT_GUEST_FAILED);
        assert_eq!(
            exit_code(status(0), None, &Console::default()).0,
            EXIT_GUEST_FAILED
        );
        let accepted = console(&format!("{ACCEPTED}\r\nreboot: Power down\n"));
        assert_eq!(exit_code(status(0), None, &accepted).0, 0);
        // Only that whole line counts, and a failure beside it still fails.
        for text in [
            format!("x {ACCEPTED}\nreboot: Power down\n"),
            format!("{ACCEPTED}\nKernel panic - not syncing: x\nreboot: Power down\n"),
            format!("{ACCEPTED}\n"),
        ] {
            let c = console(&text);
            assert_eq!(
                exit_code(status(0), None, &c).0,
                EXIT_GUEST_FAILED,
                "{text}"
            );
        }
        assert_eq!(exit_code(status(3), None, &clean).0, 3);
        assert_eq!(exit_code(status(75), None, &clean).0, 1);
        assert_eq!(exit_code(status(0), Some(libc::SIGTERM), &clean).0, 143);
        assert_eq!(
            exit_code(ExitStatus::from_raw(libc::SIGKILL), None, &clean).0,
            137
        );
    }

    #[test]
    fn console_lines_split_across_reads() {
        let mut c = Console::default();
        c.feed(b"reboot: Pow");
        c.feed(b"er down");
        c.finish();
        assert!(c.powered_off);
        assert!(c.failure.is_none());
    }

    #[tokio::test]
    async fn the_exit_code_follows_qemu_and_the_console() {
        let run =
            |s: &'static str| async move { supervise::<Idle>(&sh(s), None, GRACE).await.unwrap() };
        assert_eq!(run("echo 'reboot: Power down'; exit 0").await, 0);
        assert_eq!(
            run("echo 'Kernel panic - not syncing'; exit 0").await,
            EXIT_GUEST_FAILED
        );
        assert_eq!(run("exit 0").await, EXIT_GUEST_FAILED);
        assert_eq!(run("exit 3").await, 3);
        assert!(
            supervise::<Idle>(&["/nonexistent/qemu".into()], None, GRACE)
                .await
                .is_err()
        );
    }

    /// Each boot counts itself in a file. The first one accepts, and the next one ends with `then`.
    #[tokio::test]
    async fn an_accepted_handoff_starts_the_vm_again() {
        let dir = std::env::temp_dir().join(format!("triton-kbs-again-{}", std::process::id()));
        for (then, code) in [
            ("echo 'reboot: Power down'", 0),
            ("echo 'Kernel panic - not syncing'", EXIT_GUEST_FAILED),
            ("exit 3", 3),
        ] {
            let _ = std::fs::remove_file(&dir);
            let boots = dir.display();
            let script = format!(
                "echo x >> {boots}; if [ $(wc -l < {boots}) = 1 ]; then echo '{ACCEPTED}'; \
                 echo 'reboot: Power down'; else {then}; fi"
            );
            let got = supervise::<Idle>(&sh(&script), None, GRACE).await.unwrap();
            assert_eq!(got, code, "{then}");
            assert_eq!(std::fs::read_to_string(&dir).unwrap(), "x\nx\n");
        }
        // A receiver that fails after it said so does not start again.
        let _ = std::fs::remove_file(&dir);
        let script = format!("echo x >> {}; echo '{ACCEPTED}'; exit 0", dir.display());
        let got = supervise::<Idle>(&sh(&script), None, GRACE).await.unwrap();
        assert_eq!(got, EXIT_GUEST_FAILED);
        assert_eq!(std::fs::read_to_string(&dir).unwrap(), "x\n");
        let _ = std::fs::remove_file(&dir);
    }

    #[tokio::test]
    async fn a_vm_that_does_not_start_again_is_an_error() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::temp_dir().join(format!("triton-kbs-gone-{}", std::process::id()));
        let script = format!("#!/bin/sh\nrm $0\necho '{ACCEPTED}'\necho 'reboot: Power down'\n");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let argv = [path.display().to_string()];
        let e = supervise::<Idle>(&argv, None, GRACE).await.unwrap_err();
        assert!(e.to_string().contains("start "), "{e}");
    }

    /// Counts checks once the child has written its pidfile, so a stop never races the write.
    struct After {
        calls: Arc<AtomicU32>,
        at: u32,
        then: fn() -> Result<Check>,
        pidfile: std::path::PathBuf,
    }

    impl Monitor for After {
        async fn check(&mut self) -> Result<Check> {
            if !self.pidfile.exists() {
                return Ok(Check::Continue);
            }
            if self.calls.fetch_add(1, Ordering::SeqCst) + 1 >= self.at {
                (self.then)()
            } else {
                Ok(Check::Continue)
            }
        }
    }

    /// Writes the shell's pid through a rename, so the pidfile is absent or complete.
    fn write_pid(pidfile: &std::path::Path) -> String {
        let p = pidfile.display();
        format!("echo $$ > {p}.tmp && mv {p}.tmp {p}")
    }

    /// A child that records its pid and runs until stopped.
    fn long_child(pidfile: &std::path::Path) -> Vec<String> {
        sh(&format!("{}; exec sleep 60", write_pid(pidfile)))
    }

    fn gone(pidfile: &std::path::Path) -> bool {
        let pid: libc::pid_t = std::fs::read_to_string(pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: signal 0 only checks that the pid exists.
        unsafe { libc::kill(pid, 0) != 0 }
    }

    fn pidfile(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "triton-kbs-launch-{tag}-{}.pid",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[tokio::test]
    async fn a_stop_from_the_monitor_stops_and_reaps_qemu() {
        let calls = Arc::new(AtomicU32::new(0));
        let m = After {
            calls: calls.clone(),
            at: 2,
            then: || Ok(Check::Stop(EXIT_TCB_CHANGED)),
            pidfile: pidfile("stop"),
        };
        let file = m.pidfile.clone();
        let code = supervise(
            &long_child(&file),
            Some((Duration::from_millis(100), m)),
            GRACE,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_TCB_CHANGED);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(gone(&file));
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test]
    async fn a_monitor_error_stops_and_reaps_qemu() {
        let m = After {
            calls: Arc::default(),
            at: 1,
            then: || Err(err!("read /dev/sev")),
            pidfile: pidfile("error"),
        };
        let file = m.pidfile.clone();
        let e = supervise(
            &long_child(&file),
            Some((Duration::from_millis(100), m)),
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, "read /dev/sev");
        assert!(gone(&file));
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test]
    async fn a_qemu_that_ignores_sigterm_is_killed_after_the_grace() {
        let m = After {
            calls: Arc::default(),
            at: 1,
            then: || Ok(Check::Stop(EXIT_TCB_CHANGED)),
            pidfile: pidfile("grace"),
        };
        let file = m.pidfile.clone();
        let script = format!(
            "trap '' TERM; {}; while :; do sleep 0.1; done",
            write_pid(&file)
        );
        let started = std::time::Instant::now();
        let code = supervise(
            &sh(&script),
            Some((Duration::from_millis(200), m)),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_TCB_CHANGED);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(gone(&file));
        let _ = std::fs::remove_file(file);
    }
}
