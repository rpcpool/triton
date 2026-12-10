//! The writer's own sandbox, on top of the one that the key holder starts it in. After its
//! start the writer reaches its index directory and Trustee's port and nothing else, and it
//! makes only the system calls of [`calls`].

use std::os::fd::BorrowedFd;

use triton_kbs_sandbox::fence::Rules;
use triton_kbs_sandbox::filter::{self, Call, Filter, call};

/// The Landlock rules after the start: the index directory and a TCP connection to Trustee.
/// The admin key is read and the listener is bound before, so neither is here.
pub fn rules() -> Rules {
    Rules {
        connect: vec![crate::TRUSTEE.port()],
        ..Rules::default()
    }
}

/// Enters [`rules`] with `index` as the one directory. Call it before any other thread starts.
pub fn fence(index: BorrowedFd<'_>) -> std::io::Result<()> {
    rules()
        .build_with(&[index])
        .map_err(std::io::Error::other)?
        .enter()
}

/// The system calls of the running writer: [`filter::runtime`] and the calls of the index,
/// which opens, lists, makes and removes entries under directory descriptors.
pub fn calls() -> Vec<Call> {
    let mut calls = filter::runtime();
    calls.extend(
        [
            libc::SYS_openat,
            libc::SYS_mkdirat,
            libc::SYS_unlinkat,
            libc::SYS_getdents64,
            libc::SYS_fsync,
            libc::SYS_syncfs,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
        ]
        .map(call),
    );
    calls
}

/// Puts every thread under the allow filter of [`calls`]. Any other call kills the writer.
pub fn seal() -> std::io::Result<()> {
    Filter::allow(&calls())
        .map_err(std::io::Error::other)?
        .enter_all_threads()
}
