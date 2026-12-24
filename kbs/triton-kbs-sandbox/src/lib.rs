//! The sandbox of each process in the Triton confidential KBS VM: a Landlock rule set for files
//! and TCP ports ([`fence`]) and a seccomp filter for system calls ([`filter`]). A process that
//! the kernel does not confine does not start. [`console`] writes the log lines of each process.

pub mod console;
#[cfg(target_os = "linux")]
pub mod fence;
#[cfg(target_os = "linux")]
pub mod filter;

/// Why a sandbox was not built. Entering a built sandbox fails with the errno of the kernel.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Landlock ABI {0} is below the required ABI {1}")]
    OldAbi(i32, i32),
    #[error("Landlock: {0}")]
    Landlock(String),
    #[error("seccomp: {0}")]
    Seccomp(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
