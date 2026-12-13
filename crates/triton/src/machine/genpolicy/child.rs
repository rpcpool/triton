//! How this binary starts itself as genpolicy. It uses only the standard library, so
//! `tests/genpolicy_child.rs` builds this file too and starts the real binary with it.

#[cfg(not(unix))]
pub use other::*;
#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// The name that this binary runs genpolicy under, as the first word of its arguments.
    pub const CHILD_NAME: &str = "genpolicy";
    /// The child gets no variable with this prefix: the API token and the other CLI settings.
    const OWN_ENV_PREFIX: &str = "TRITON_";

    /// True when this process is the genpolicy child that [`command`] starts.
    pub fn invoked_as_child() -> bool {
        is_child_name(std::env::args_os().next().as_deref())
    }

    pub fn is_child_name(arg0: Option<&OsStr>) -> bool {
        arg0 == Some(OsStr::new(CHILD_NAME))
    }

    /// This binary. Linux starts the running file itself, whatever its path now holds.
    pub fn own_program() -> std::io::Result<PathBuf> {
        if cfg!(target_os = "linux") {
            return Ok(PathBuf::from("/proc/self/exe"));
        }
        std::env::current_exe()
    }

    /// The variables of `parent` that the genpolicy child gets: all but the CLI's own.
    fn child_env(
        parent: impl Iterator<Item = (OsString, OsString)>,
    ) -> impl Iterator<Item = (OsString, OsString)> {
        parent.filter(|(name, _)| !name.to_string_lossy().starts_with(OWN_ENV_PREFIX))
    }

    /// Starts `program` as genpolicy in `work`, with no input and with `parent_env` less the CLI's own.
    pub fn command(
        program: &Path,
        work: &Path,
        parent_env: impl Iterator<Item = (OsString, OsString)>,
    ) -> std::io::Result<Command> {
        let mut command = Command::new(program);
        command
            .arg0(CHILD_NAME)
            .current_dir(work)
            .stdin(Stdio::null())
            .env_clear()
            .envs(child_env(parent_env));
        Ok(command)
    }
}

/// A build for a system other than Unix holds no genpolicy, so it starts none.
#[cfg(not(unix))]
mod other {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub fn own_program() -> std::io::Result<PathBuf> {
        std::env::current_exe()
    }

    pub fn command(
        _program: &Path,
        _work: &Path,
        _parent_env: impl Iterator<Item = (OsString, OsString)>,
    ) -> std::io::Result<Command> {
        Err(std::io::Error::other(
            "this build of triton has no genpolicy; run the command on Linux or macOS",
        ))
    }
}
