//! `triton-kbs-init`: mounts the VM filesystems, unseals TMK or runs genesis on a blank disk,
//! opens the encrypted data area, derives the KBS keys, serves the RA-TLS evidence and the
//! genesis record, and supervises the optional service. Every fatal error powers the VM off.
//! Logs hold no keys.

#[cfg(target_os = "linux")]
fn run(runtime: &tokio::runtime::Runtime) -> triton_kbs_init::Result<std::convert::Infallible> {
    use triton_kbs_init::{Error, config, confine, disk, fatal, mounts, net, supervise};

    fatal::harden()?;
    // The watcher runs on a worker thread, so a signal powers off even if boot below stalls.
    let signals = {
        let _context = runtime.enter();
        fatal::Signals::install()?
    };
    fatal::watch(runtime.handle(), signals, |name| {
        fatal::power_off(&Error::Shutdown(name))
    });
    if cfg!(feature = "snp-diag") {
        // The diagnostic needs only /dev/sev-guest; it never touches the data disk.
        mounts::apply(&mounts::kernel_plan(), &mounts::System)?;
        return diag();
    }
    let device = mounts::data_device(config::DATA_DEVICE)?;
    let disk = disk::Dm::new(device, config::DATA_FSTYPE, config::STATE_DIR)?;
    mounts::apply(&mounts::kernel_plan(), &mounts::System)?;
    // Before any other process exists: no ptrace attach and no core dump for the life of the VM.
    confine::apply_sysctls(std::path::Path::new(config::SYSCTL_DIR))?;
    eprintln!("triton-kbs-init: ptrace scope 3, core dumps off");
    mounts::wait_for(device, &mounts::System)?;
    let n = &config::GUEST_NET;
    net::configure(n)?;
    eprintln!(
        "triton-kbs-init: network {} {}/{} via {}",
        n.interface, n.address, n.prefix, n.gateway
    );
    let services = supervise::services(config::CHILD_COMMAND)?;

    if cfg!(feature = "insecure-test-boot") {
        return test_boot(runtime, &disk, services);
    }
    serve(runtime, &disk, services)
}

#[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
fn test_boot(
    runtime: &tokio::runtime::Runtime,
    disk: &dyn triton_kbs_init::disk::Storage,
    services: Vec<triton_kbs_init::supervise::Service>,
) -> triton_kbs_init::Result<std::convert::Infallible> {
    Err(triton_kbs_init::test_boot::run(runtime, disk, services))
}

#[cfg(all(target_os = "linux", not(feature = "insecure-test-boot")))]
fn test_boot(
    _: &tokio::runtime::Runtime,
    _: &dyn triton_kbs_init::disk::Storage,
    _: Vec<triton_kbs_init::supervise::Service>,
) -> triton_kbs_init::Result<std::convert::Infallible> {
    Err(triton_kbs_init::Error::Config("not a test build".into()))
}

#[cfg(all(target_os = "linux", feature = "snp-diag"))]
fn diag() -> triton_kbs_init::Result<std::convert::Infallible> {
    Err(triton_kbs_init::diag::run())
}

#[cfg(all(target_os = "linux", not(feature = "snp-diag")))]
fn diag() -> triton_kbs_init::Result<std::convert::Infallible> {
    Err(triton_kbs_init::Error::Config(
        "not a diagnostic build".into(),
    ))
}

#[cfg(target_os = "linux")]
fn serve(
    runtime: &tokio::runtime::Runtime,
    disk: &dyn triton_kbs_init::disk::Storage,
    services: Vec<triton_kbs_init::supervise::Service>,
) -> triton_kbs_init::Result<std::convert::Infallible> {
    use std::sync::Arc;

    use triton_kbs_init::boot::{self, Origin};
    use triton_kbs_init::endorse::{self, Endorsed};
    use triton_kbs_init::sev_guest::SevGuest;
    use triton_kbs_init::{
        Error, admin, config, confine, evidence, genesis, keys, mounts, proxy, ratls, supervise,
        tls, token, trustee,
    };

    // A header that is neither blank nor holds a parseable sealed slot powers off here,
    // before the firmware is touched.
    let header = boot::read_header(disk)?;
    let names = config::server_names()?;
    let guest = Arc::new(SevGuest::open()?);
    let roots = triton_attest::Roots::pinned()?;
    // No verified VCEK, no boot: genesis, the leaf and the evidence all carry it.
    let reports = Arc::new(Endorsed::new(guest.clone(), &roots, &|| {
        endorse::read_fw_cfg(endorse::FW_CFG_CERTS)
    })?);
    eprintln!(
        "triton-kbs-init: VCEK from {}: {} chip {} tcb {}",
        reports.source,
        reports.product(),
        hex::encode(reports.vcek().hw_id()),
        reports.vcek().tcb()
    );
    // Host input, checked before the disk opens: each guest VCEK must chain to its product ASK.
    let raw = endorse::read_fw_cfg_bounded(
        endorse::FW_CFG_GUEST_VCEKS,
        triton_attest::guestvceks::MAX_LEN,
    )?;
    let guests = trustee::guest_vceks(raw.as_deref(), &roots)?;
    for (vcek, _) in &guests {
        eprintln!(
            "triton-kbs-init: guest VCEK chip {} tcb {}",
            hex::encode(vcek.hw_id()),
            vcek.tcb()
        );
    }
    let me = boot::identity(reports.as_ref())?;
    // The product comes from the VCEK that chains to a pinned ASK.
    let min_tcb = config::min_seal_tcb(reports.product());
    let boot::Booted { state, origin, .. } = boot::start(
        disk,
        &header,
        guest.as_ref(),
        &me,
        config::RELEASE,
        &min_tcb,
    )?;
    eprintln!("triton-kbs-init: {} TMK: {origin:?}", config::RELEASE);

    let dir = disk.state_dir();
    if origin == Origin::Genesis {
        let path =
            boot::write_genesis_record(dir, &state.tmk, config::RELEASE, reports.as_ref(), &roots)?;
        eprintln!("triton-kbs-init: wrote {}", path.display());
    }
    let record = boot::load_genesis_record(dir, &state.tmk)?;
    eprintln!("triton-kbs-init: genesis {}", hex::encode(record.hash()?));
    let keys = keys::DerivedKeys::derive(&state.tmk, state.ca_epoch);
    // Nothing below needs TMK. Dropping the Zeroizing copy wipes it.
    let triton_kbs_init::seal::State {
        tmk, state_version, ..
    } = state;
    drop(tmk);
    let instance = ratls::Instance::new(
        &keys,
        state_version,
        &record.hash()?,
        config::RELEASE,
        &names,
        reports.as_ref(),
        &roots,
    )?;
    eprintln!(
        "triton-kbs-init: binding {}",
        String::from_utf8_lossy(&instance.binding_json)
    );

    let router = evidence::router(
        reports.clone(),
        &instance.binding_json,
        config::MAX_REPORT_JOBS,
    )?
    .merge(genesis::router(&record)?)
    .merge(proxy::router(
        proxy::Upstreams {
            trustee: config::TRUSTEE,
            writer: config::WRITER,
        },
        proxy::Limits::default(),
    ));
    let config = tls::server_config(&instance)?;
    // Each service reads only its own files: the AS the token key and the VCEK store, the KBS
    // its storage, the writer the admin key.
    token::write(
        std::path::Path::new(config::TOKEN_DIR),
        &keys,
        confine::AS.id,
    )?;
    trustee::prepare(dir, confine::KBS.id, confine::KBS.id)?;
    // Trustee and the writer read the admin key pair at start, so it exists before both.
    admin::prepare(std::path::Path::new(config::ADMIN_DIR), confine::WRITER.id)?;
    let store = std::path::Path::new(config::KDS_STORE);
    trustee::stage_vcek(store, reports.vcek(), reports.vcek_der())?;
    trustee::stage_guest_vceks(store, &guests)?;
    confine::share_tree(store, confine::AS.id, 0o750, 0o440)?;
    confine::lock_dev(mounts::data_device(config::DATA_DEVICE)?)?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(config::LISTEN)
            .await
            .map_err(|e| Error::Io(config::LISTEN.into(), e))?;
        Err(supervise::serve(listener, config, router, services).await)
    })
}

#[cfg(target_os = "linux")]
fn main() {
    use triton_kbs_init::{Error, fatal};

    // The test init starts itself under each service identity to probe it from the inside.
    #[cfg(feature = "insecure-test-boot")]
    if let Some(code) = triton_kbs_init::test_boot::child_probe() {
        std::process::exit(code);
    }
    fatal::install_panic_hook();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => fatal::power_off(&Error::Io("runtime".into(), e)),
    };
    // Power off while the runtime lives: dropping it would wait on stalled firmware requests.
    let err = match run(&runtime) {
        Ok(never) => match never {},
        Err(e) => e,
    };
    fatal::power_off(&err)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("triton-kbs-init: SEV-SNP guests run Linux only");
    std::process::exit(1);
}
