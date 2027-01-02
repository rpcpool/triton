//! `triton-kbs-writer`: the key holder starts it after Trustee and restarts it when it exits.
//! Its arguments are the ticket audience and the genesis hash of this KBS series.

use std::sync::Arc;

use triton_kbs_sandbox::console;

use triton_kbs_writer::admin::AdminKey;
use triton_kbs_writer::api::{self, App};
use triton_kbs_writer::ticket::Keys;
use triton_kbs_writer::trustee::Trustee;

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    console!("triton-kbs-writer: fatal: {what}: {e}");
    std::process::exit(1)
}

/// Takes the ticket audience and the genesis hash from the arguments. Nothing else may follow.
fn arguments() -> (String, [u8; 64]) {
    let usage = "usage: triton-kbs-writer <ticket audience> <genesis hash in hex>";
    let mut args = std::env::args().skip(1);
    let (Some(audience), Some(genesis), None) = (args.next(), args.next(), args.next()) else {
        fail("arguments", usage)
    };
    let mut hash = [0; 64];
    hex::decode_to_slice(genesis, &mut hash).unwrap_or_else(|_| fail("arguments", usage));
    (audience, hash)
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
    let (audience, genesis) = arguments();
    let keys = Keys::compiled()
        .and_then(|keys| keys.for_audience(&audience))
        .unwrap_or_else(|e| fail("ticket keys", e));
    let pem = zeroize::Zeroizing::new(
        std::fs::read_to_string(triton_kbs_writer::ADMIN_KEY)
            .unwrap_or_else(|e| fail(triton_kbs_writer::ADMIN_KEY, e)),
    );
    let admin = AdminKey::from_pem(&pem).unwrap_or_else(|e| fail("admin key", e));
    drop(pem);
    let listener = std::net::TcpListener::bind(triton_kbs_writer::LISTEN)
        .unwrap_or_else(|e| fail("listen", e));
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|e| fail("listen", e));
    let internal = std::net::TcpListener::bind(triton_kbs_writer::GRANTS)
        .unwrap_or_else(|e| fail("grant listener", e));
    internal
        .set_nonblocking(true)
        .unwrap_or_else(|e| fail("grant listener", e));
    // The key is read and the ports are bound. From here the writer reaches Trustee's port and
    // no file. This is the one thread so far, and each later thread inherits it.
    triton_kbs_writer::sandbox::fence().unwrap_or_else(|e| fail("Landlock", e));
    let trustee = Trustee::new(triton_kbs_writer::TRUSTEE, admin);
    let app = Arc::new(App::new(keys, trustee, api::system_clock, genesis));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail("runtime", e));
    runtime.block_on(async {
        let listener =
            tokio::net::TcpListener::from_std(listener).unwrap_or_else(|e| fail("listen", e));
        let internal = tokio::net::TcpListener::from_std(internal)
            .unwrap_or_else(|e| fail("grant listener", e));
        triton_kbs_writer::sandbox::seal().unwrap_or_else(|e| fail("seccomp", e));
        console!(
            "triton-kbs-writer: listening on {} with {} ticket keys [{}]",
            triton_kbs_writer::LISTEN,
            app.keys.len(),
            app.keys.kids().collect::<Vec<_>>().join(" ")
        );
        console!("triton-kbs-writer: accepts tickets for {audience} only");
        if let Err(e) = tokio::try_join!(
            async { axum::serve(internal, api::grant_router(app.clone())).await },
            async { axum::serve(listener, api::router(app.clone())).await },
        ) {
            fail("serve", e);
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    console!("triton-kbs-writer: the KBS VM runs Linux only");
    std::process::exit(1);
}
