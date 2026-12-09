//! `triton-kbs-writer`: the init starts it after Trustee and restarts it when it exits.

use std::sync::Arc;

use triton_kbs_writer::admin::AdminKey;
use triton_kbs_writer::api::{self, App};
use triton_kbs_writer::ticket::Keys;
use triton_kbs_writer::trustee::Trustee;

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("triton-kbs-writer: fatal: {what}: {e}");
    std::process::exit(1)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    #[cfg(feature = "insecure-test-keys")]
    eprintln!(
        "triton-kbs-writer: {}: trusts the test ticket key",
        triton_kbs_writer::MARKER
    );
    // The admin key stays out of core dumps and out of reach of any other process.
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .unwrap_or_else(|e| fail("PR_SET_DUMPABLE", e));
    }
    let keys = Keys::compiled().unwrap_or_else(|e| fail("ticket keys", e));
    let pem = std::fs::read_to_string(triton_kbs_writer::ADMIN_KEY)
        .unwrap_or_else(|e| fail(triton_kbs_writer::ADMIN_KEY, e));
    let admin = AdminKey::from_pem(&pem).unwrap_or_else(|e| fail("admin key", e));
    drop(pem);
    let app = Arc::new(App {
        keys,
        trustee: Trustee::new(triton_kbs_writer::TRUSTEE, admin),
        clock: api::system_clock,
        puts: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind(triton_kbs_writer::LISTEN)
        .await
        .unwrap_or_else(|e| fail("listen", e));
    eprintln!(
        "triton-kbs-writer: listening on {} with {} ticket keys [{}]",
        triton_kbs_writer::LISTEN,
        app.keys.len(),
        app.keys.kids().collect::<Vec<_>>().join(" ")
    );
    if let Err(e) = axum::serve(listener, api::router(app)).await {
        fail("serve", e);
    }
}
