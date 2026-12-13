//! The writer's own sandbox, on top of the one that the key holder starts it in. After its
//! start the writer reaches Trustee's port and no file, and it makes only the system calls of
//! [`calls`].

use triton_kbs_sandbox::fence::Rules;
use triton_kbs_sandbox::filter::{self, Call, Filter};

/// The Landlock rules after the start: a TCP connection to Trustee and no path. The admin key
/// is read and the listener is bound before, so neither is here.
pub fn rules() -> Rules {
    Rules {
        connect: vec![crate::TRUSTEE.port()],
        ..Rules::default()
    }
}

/// Enters [`rules`]. Call it before any other thread starts.
pub fn fence() -> std::io::Result<()> {
    rules().build().map_err(std::io::Error::other)?.enter()
}

/// The system calls of the running writer: [`filter::runtime`] and no file call.
pub fn calls() -> Vec<Call> {
    filter::runtime()
}

/// Puts every thread under the allow filter of [`calls`]. Any other call kills the writer.
pub fn seal() -> std::io::Result<()> {
    Filter::allow(&calls())
        .map_err(std::io::Error::other)?
        .enter_all_threads()
}
