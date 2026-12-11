//! The host side of the SNP hardware check: child processes with a deadline, the kernel log,
//! and small file helpers.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The exit code of a run that its deadline stopped, as `timeout` reports it.
pub const TIMED_OUT: i32 = 124;
const POLL: Duration = Duration::from_millis(50);

/// A child that gets SIGTERM at its deadline.
pub struct Running {
    child: Child,
    deadline: Instant,
    timed_out: bool,
    status: Option<ExitStatus>,
}

impl Running {
    pub fn start(
        argv: &[String],
        stdout: File,
        stderr: File,
        deadline: Instant,
    ) -> std::io::Result<Self> {
        let child = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()?;
        Ok(Self {
            child,
            deadline,
            timed_out: false,
            status: None,
        })
    }

    /// `max`, or the time to the deadline when that is shorter. None at the deadline.
    pub fn left(&self, max: Duration) -> Option<Duration> {
        let left = self.deadline.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then_some(left.min(max))
    }

    /// Sends SIGTERM to the child when it still runs.
    pub fn terminate(&mut self) {
        if !self.exited() {
            // SAFETY: the child is not reaped yet, so the pid still names it.
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        }
    }

    /// Whether the child has exited. A child past its deadline gets SIGTERM once.
    pub fn exited(&mut self) -> bool {
        if self.status.is_none() {
            self.status = self.child.try_wait().ok().flatten();
        }
        if self.status.is_none() && !self.timed_out && Instant::now() >= self.deadline {
            self.timed_out = true;
            self.terminate();
        }
        self.status.is_some()
    }

    /// Waits for the exit. Returns the exit code, 128 plus the signal, or 124 after the deadline.
    pub fn wait(mut self) -> i32 {
        while !self.exited() {
            std::thread::sleep(POLL);
        }
        let status = self.status.unwrap_or_default();
        if self.timed_out {
            TIMED_OUT
        } else {
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        }
    }
}

/// Records in the run's log that `program` did not start. Returns the shell's exit code for it.
pub fn spawn_failed(log: &str, program: &str, error: &std::io::Error) -> i32 {
    let line = format!("{program}: {error}\n");
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .and_then(|mut f| f.write_all(line.as_bytes()));
    if error.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}

pub fn is_char_device(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_char_device())
}

/// Sets the size of `path`, which it creates when missing.
pub fn truncate(path: &Path, len: u64) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?
        .set_len(len)
}

/// `bytes` random bytes from the kernel, as hex.
pub fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(hex::encode(buf))
}

/// Every record that the kernel log holds now, or nothing when the log is unreadable.
pub fn read_kmsg() -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(mut log) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
    else {
        return out;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    // One read returns one record. EPIPE means that the kernel dropped records; the next read goes on.
    let mut record = [0u8; 8192];
    while Instant::now() < deadline {
        match log.read(&mut record) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&record[..n]),
            Err(e) if e.raw_os_error() == Some(libc::EPIPE) => {}
            Err(_) => break,
        }
    }
    out
}
