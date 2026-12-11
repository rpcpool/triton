//! `triton-kbs-writer`: the key holder starts it after Trustee and restarts it when it exits.
//! Its arguments are the ticket audience of this KBS series and the open descriptor of its
//! index directory on the data disk.

use std::sync::Arc;

use triton_kbs_sandbox::console;

use triton_kbs_writer::admin::AdminKey;
use triton_kbs_writer::api::{self, App};
use triton_kbs_writer::index::Index;
use triton_kbs_writer::ticket::Keys;
use triton_kbs_writer::trustee::Trustee;

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    console!("triton-kbs-writer: fatal: {what}: {e}");
    std::process::exit(1)
}

/// Takes the ticket audience and the index directory from the arguments. Nothing else may
/// follow them.
#[cfg(target_os = "linux")]
fn arguments() -> (String, Index) {
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};
    let usage = "usage: triton-kbs-writer <ticket audience> <index directory fd>";
    let mut args = std::env::args().skip(1);
    let audience = args.next().unwrap_or_else(|| fail("arguments", usage));
    let fd: RawFd = match (args.next().and_then(|a| a.parse().ok()), args.next()) {
        (Some(fd), None) if fd >= 3 => fd,
        _ => fail("arguments", usage),
    };
    // SAFETY: the key holder passed this open descriptor to this process alone.
    let dir = unsafe { OwnedFd::from_raw_fd(fd) };
    let cloexec = rustix::io::fcntl_setfd(&dir, rustix::io::FdFlags::CLOEXEC);
    cloexec.unwrap_or_else(|e| fail("index directory", e));
    let index = Index::new(dir).unwrap_or_else(|e| fail("index directory", e));
    (audience, index)
}

#[cfg(target_os = "linux")]
fn main() {
    triton_kbs_sandbox::console::panic_hook("triton-kbs-writer");
    #[cfg(feature = "insecure-test-keys")]
    console!(
        "triton-kbs-writer: {}: trusts the test ticket key",
        triton_kbs_writer::MARKER
    );
    // The admin key stays out of core dumps and out of reach of any other process.
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .unwrap_or_else(|e| fail("PR_SET_DUMPABLE", e));
    }
    let (audience, index) = arguments();
    let keys = Keys::compiled()
        .and_then(|keys| keys.for_audience(&audience))
        .unwrap_or_else(|e| fail("ticket keys", e));
    let pem = std::fs::read_to_string(triton_kbs_writer::ADMIN_KEY)
        .unwrap_or_else(|e| fail(triton_kbs_writer::ADMIN_KEY, e));
    let admin = AdminKey::from_pem(&pem).unwrap_or_else(|e| fail("admin key", e));
    drop(pem);
    let listener = std::net::TcpListener::bind(triton_kbs_writer::LISTEN)
        .unwrap_or_else(|e| fail("listen", e));
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|e| fail("listen", e));
    // The key is read and the port is bound. From here the writer reaches its index and
    // Trustee's port only. This is the one thread so far, and each later thread inherits it.
    triton_kbs_writer::sandbox::fence(index.root()).unwrap_or_else(|e| fail("Landlock", e));
    let trustee = Trustee::new(triton_kbs_writer::TRUSTEE, admin);
    let app = App::new(keys, trustee, api::system_clock, index)
        .unwrap_or_else(|e| fail("index directory", e));
    let app = Arc::new(app);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail("runtime", e));
    runtime.block_on(async {
        let listener =
            tokio::net::TcpListener::from_std(listener).unwrap_or_else(|e| fail("listen", e));
        triton_kbs_writer::sandbox::seal().unwrap_or_else(|e| fail("seccomp", e));
        console!(
            "triton-kbs-writer: listening on {} with {} ticket keys [{}]",
            triton_kbs_writer::LISTEN,
            app.keys.len(),
            app.keys.kids().collect::<Vec<_>>().join(" ")
        );
        console!("triton-kbs-writer: accepts tickets for {audience} only");
        tokio::spawn(api::reconcile_until_done(app.clone()));
        if let Err(e) = axum::serve(listener, api::router(app)).await {
            fail("serve", e);
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    console!("triton-kbs-writer: the KBS VM runs Linux only");
    std::process::exit(1);
}
