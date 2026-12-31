//! The host-side launcher of the KBS VM. It checks the image files against `SHA256SUMS`, reads
//! the chip ID and REPORTED_TCB from `/dev/sev`, fetches and verifies the VCEK chain from AMD KDS,
//! writes it as a GHCB certificate table and supervises QEMU.

pub mod app;
pub mod args;
pub mod cache;
pub mod cpus;
pub mod image;
pub mod kds;
pub mod platform;
pub mod qemu;
pub mod supervise;
#[cfg(feature = "insecure-tcg")]
pub mod tcg;
pub mod watch;

use std::fmt;

/// A launcher failure. The message names the step and the cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Builds an [`Error`] from a format string.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => { $crate::Error(format!($($arg)*)) };
}

/// Writes one launcher log line to stderr in one `write` call.
pub fn log(msg: impl fmt::Display) {
    use std::io::Write as _;
    let _ = std::io::stderr().write_all(format!("triton-kbs-launch: {msg}\n").as_bytes());
}

/// Quotes argv for a log line, in a form a POSIX shell reads back.
pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            let plain = !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"%+,-./:=@_".contains(&b));
            if plain {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_join_quotes_only_when_needed() {
        let argv = ["qemu", "-append", "a b", "it's", ""].map(String::from);
        assert_eq!(shell_join(&argv), r"qemu -append 'a b' 'it'\''s' ''");
    }

    #[cfg(not(feature = "insecure-tcg"))]
    #[test]
    fn the_release_sources_have_no_test_mode() {
        for src in [
            include_str!("main.rs"),
            include_str!("app.rs"),
            include_str!("lib.rs"),
            include_str!("args.rs"),
            include_str!("qemu.rs"),
            include_str!("supervise.rs"),
        ] {
            let marker = ["INSECURE", "TEST", "LAUNCHER"].join(" ");
            assert!(!src.contains(&marker));
            assert!(!src.contains(&["-ac", "cel"].concat()));
        }
    }
}
