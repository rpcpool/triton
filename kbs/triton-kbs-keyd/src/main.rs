//! `triton-kbs-keyd`: mounts the VM filesystems, unseals TMK or runs genesis on a blank disk,
//! opens the encrypted data area, derives the KBS keys, and supervises the services. It signs
//! the RA-TLS leaf, makes the evidence and decides each handoff for the front over one typed
//! channel. It accepts no network connection itself: once the services run, a seccomp filter
//! refuses it every network call. Every fatal error powers the VM off. Logs hold no keys.

use triton_kbs_sandbox::console;

#[cfg(target_os = "linux")]
fn run(runtime: &tokio::runtime::Runtime) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    use triton_kbs_keyd::{Error, config, confine, disk, fatal, mounts, net, supervise};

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
    let disk = std::sync::Arc::new(disk::Dm::new(
        device,
        config::DATA_FSTYPE,
        config::STATE_DIR,
    )?);
    mounts::apply(&mounts::kernel_plan(), &mounts::System)?;
    // Before any other process exists: no ptrace attach and no core dump for the life of the VM.
    confine::apply_sysctls(std::path::Path::new(config::SYSCTL_DIR))?;
    console!("triton-kbs-keyd: ptrace scope 3, core dumps off");
    let mode = triton_kbs_keyd::boot::BootMode::read()?;
    // Host input: a label for genesis, and a guard on every other boot.
    let series = triton_kbs_keyd::boot::read_series()?;
    let receive = mode == triton_kbs_keyd::boot::BootMode::Receive;
    if receive {
        console!("triton-kbs-keyd: boot mode receive: the data disk stays closed");
    } else {
        mounts::wait_for(device, &mounts::System)?;
    }
    let n = &config::GUEST_NET;
    net::configure(n)?;
    console!(
        "triton-kbs-keyd: network {} {}/{} via {}",
        n.interface,
        n.address,
        n.prefix,
        n.gateway
    );
    let services = supervise::services(config::CHILD_COMMAND)?;

    if cfg!(feature = "insecure-test-boot") {
        return test_boot(runtime, disk, services, mode, series);
    }
    if receive {
        return receive_mode(runtime, services, series);
    }
    serve(runtime, disk, services, mode, series)
}

#[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
fn test_boot(
    runtime: &tokio::runtime::Runtime,
    disk: std::sync::Arc<triton_kbs_keyd::disk::Dm>,
    services: Vec<triton_kbs_keyd::supervise::Service>,
    mode: triton_kbs_keyd::boot::BootMode,
    series: Option<String>,
) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    Err(triton_kbs_keyd::test_boot::run(
        runtime, disk, services, mode, series,
    ))
}

#[cfg(all(target_os = "linux", not(feature = "insecure-test-boot")))]
fn test_boot(
    _: &tokio::runtime::Runtime,
    _: std::sync::Arc<triton_kbs_keyd::disk::Dm>,
    _: Vec<triton_kbs_keyd::supervise::Service>,
    _: triton_kbs_keyd::boot::BootMode,
    _: Option<String>,
) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    Err(triton_kbs_keyd::Error::Config("not a test build".into()))
}

#[cfg(all(target_os = "linux", feature = "snp-diag"))]
fn diag() -> triton_kbs_keyd::Result<std::convert::Infallible> {
    Err(triton_kbs_keyd::diag::run())
}

#[cfg(all(target_os = "linux", not(feature = "snp-diag")))]
fn diag() -> triton_kbs_keyd::Result<std::convert::Infallible> {
    Err(triton_kbs_keyd::Error::Config(
        "not a diagnostic build".into(),
    ))
}

/// Receive mode: this VM holds no identity. It checks one grant, seals it and powers off.
#[cfg(target_os = "linux")]
fn receive_mode(
    runtime: &tokio::runtime::Runtime,
    services: Vec<triton_kbs_keyd::supervise::Service>,
    series: Option<String>,
) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    use std::sync::Arc;

    use triton_kbs_keyd::endorse::{self, Endorsed};
    use triton_kbs_keyd::handoff::{self, receive};
    use triton_kbs_keyd::sev_guest::SevGuest;
    use triton_kbs_keyd::{config, confine};

    let names = config::receive_names()?;
    let guest = Arc::new(SevGuest::open()?);
    let roots = triton_attest::Roots::pinned()?;
    let reports = Arc::new(Endorsed::new(guest.clone(), &roots, &|| {
        endorse::read_fw_cfg(endorse::FW_CFG_CERTS)
    })?);
    console!(
        "triton-kbs-keyd: VCEK from {}: {} chip {} tcb {}",
        reports.source,
        reports.product(),
        hex::encode(reports.vcek().hw_id()),
        reports.vcek().tcb()
    );
    let station = receive::Station::start(
        handoff::Build::compiled(config::RELEASE)?,
        guest,
        reports,
        roots,
    )?
    .for_series(series);
    let locked = confine::lock_devices(std::path::Path::new("/dev"))?;
    console!(
        "triton-kbs-keyd: locked {} device nodes for root alone",
        locked.len()
    );
    Err(receive::serve(runtime, services, station, &names))
}

#[cfg(target_os = "linux")]
fn serve(
    runtime: &tokio::runtime::Runtime,
    disk: std::sync::Arc<triton_kbs_keyd::disk::Dm>,
    services: Vec<triton_kbs_keyd::supervise::Service>,
    mode: triton_kbs_keyd::boot::BootMode,
    series: Option<String>,
) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    use std::sync::Arc;

    use triton_kbs_keyd::boot::{self, Origin};
    use triton_kbs_keyd::disk::Storage as _;
    use triton_kbs_keyd::endorse::{self, Endorsed};
    use triton_kbs_keyd::sev_guest::SevGuest;
    use triton_kbs_keyd::{
        Error, admin, config, confine, front, handoff, keys, mounts, ratls, sandbox, supervise,
        token, trustee,
    };

    // A header that is neither blank nor holds a parseable sealed slot powers off here,
    // before the firmware is touched.
    let header = boot::read_header(disk.as_ref())?;
    let guest = Arc::new(SevGuest::open()?);
    let roots = triton_attest::Roots::pinned()?;
    // No verified VCEK, no boot: genesis, the leaf and the evidence all carry it.
    let reports = Arc::new(Endorsed::new(guest.clone(), &roots, &|| {
        endorse::read_fw_cfg(endorse::FW_CFG_CERTS)
    })?);
    console!(
        "triton-kbs-keyd: VCEK from {}: {} chip {} tcb {}",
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
        console!(
            "triton-kbs-keyd: guest VCEK chip {} tcb {}",
            hex::encode(vcek.hw_id()),
            vcek.tcb()
        );
    }
    let me = boot::identity(reports.as_ref())?;
    // The product comes from the VCEK that chains to a pinned ASK.
    let min_tcb = config::min_seal_tcb(reports.product());
    // Host input: the transfer seal of a receiver and its chain. Only this chip and build open it.
    let adopt = handoff::adopt::read()?;
    let booted = match (&header, &adopt) {
        (boot::Header::Blank, None) => {
            boot::check_genesis_tag(config::RELEASE, mode == boot::BootMode::GenesisPrerelease)?;
            boot::start(
                disk.as_ref(),
                &header,
                guest.as_ref(),
                &me,
                config::RELEASE,
                &min_tcb,
                series.as_deref(),
            )
        }
        (_, None) => boot::start(
            disk.as_ref(),
            &header,
            guest.as_ref(),
            &me,
            config::RELEASE,
            &min_tcb,
            series.as_deref(),
        ),
        (_, Some(adopt)) => boot::start_adopting(
            disk.as_ref(),
            &header,
            guest.as_ref(),
            &me,
            config::RELEASE,
            &min_tcb,
            adopt,
            &roots,
            &triton_attest::authority::known()?,
            series.as_deref(),
        ),
    };
    let boot::Booted { state, origin, .. } = booted?;
    console!("triton-kbs-keyd: {} TMK: {origin:?}", config::RELEASE);

    let dir = disk.state_dir();
    if origin == Origin::Genesis {
        let label = boot::pending_series(dir)?;
        let path = boot::write_genesis_record(
            dir,
            &state.tmk,
            config::RELEASE,
            &label,
            reports.as_ref(),
            &roots,
        )?;
        console!("triton-kbs-keyd: wrote {}", path.display());
    }
    let record = boot::load_genesis_record(dir, &state.tmk)?;
    boot::check_authority(&record.doc, state.generation)?;
    boot::check_series(&record.doc, series.as_deref())?;
    // The leaf names and the ticket audience come from the record, never from the host.
    let names = config::server_names(&record.doc.series)?;
    let services = supervise::name_audience(services, names.audience()?);
    console!("triton-kbs-keyd: genesis {}", hex::encode(record.hash()?));
    console!("triton-kbs-keyd: series {}", record.doc.series);
    let chain_doc = handoff::adopt::load_chain(
        dir,
        &record.hash()?,
        &state,
        adopt.as_ref().map(|a| &a.chain),
        &roots,
        &handoff::adopt::Approvers::of(&record.doc)?,
    )?;
    console!(
        "triton-kbs-keyd: generation {} with {} grants",
        state.generation,
        state.grants
    );
    let keys = keys::DerivedKeys::derive(&state.tmk, state.ca_epoch);
    // The sender unseals the state again for each grant. It keeps no copy of TMK.
    let sealed = Arc::new(handoff::OnDisk {
        disk: disk.clone(),
        psp: guest.clone(),
        me,
        min_tcb,
    });
    let verifier = Arc::new(handoff::relverify::Spawned::new(runtime.handle().clone())?);
    let (sender, chain) = handoff::Sender::start(
        handoff::Build::compiled(config::RELEASE)?,
        &state,
        &record,
        sealed,
        reports.clone(),
        roots.clone(),
        verifier,
    )?;
    // Nothing below needs TMK. Dropping the Zeroizing copy wipes it.
    let triton_kbs_keyd::seal::State {
        tmk, state_version, ..
    } = state;
    drop(tmk);
    let issuer = ratls::Issuer::new(
        &keys,
        state_version,
        &record.hash()?,
        config::RELEASE,
        &names,
    )?
    .with_chain(chain);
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
    confine::own_dir(
        dir,
        confine::WRITER_INDEX,
        confine::WRITER.id,
        confine::WRITER.id,
    )?;
    let store = std::path::Path::new(config::KDS_STORE);
    trustee::stage_vcek(store, reports.vcek(), reports.vcek_der())?;
    trustee::stage_guest_vceks(store, &guests)?;
    confine::share_tree(store, confine::AS.id, 0o750, 0o440)?;
    confine::lock_dev(mounts::data_device(config::DATA_DEVICE)?)?;
    // The issuer keeps the CA key. The token, registry and storage keys end here.
    drop(keys);
    let reports: Arc<dyn triton_kbs_keyd::snp::ReportSource> = reports;
    let context = front::Context::new(
        issuer,
        reports,
        roots,
        record.to_json()?,
        front::Limits::default(),
    )
    .with_handoff(sender)
    .with_chain(&chain_doc)?;
    // The key holder binds the public port and never accepts on it. Each front gets the socket.
    let link = Arc::new(front::Link::bind(config::LISTEN, Arc::new(context))?);
    let services = supervise::link_front(services, link)?;
    // The network is up and the listener is bound. This thread needs no network call again.
    sandbox::enter_thread().map_err(|e| Error::Io("seccomp".into(), e))?;
    console!("triton-kbs-keyd: the key holder makes no network call from here on");
    Err(runtime.block_on(supervise::run_all(services)))
}

#[cfg(target_os = "linux")]
fn main() {
    use triton_kbs_keyd::{Error, fatal};

    // The test init starts itself under each service identity to probe it from the inside.
    #[cfg(feature = "insecure-test-boot")]
    if let Some(code) = triton_kbs_keyd::test_boot::child_probe() {
        std::process::exit(code);
    }
    fatal::install_panic_hook();
    // The spawn thread starts first, so it never carries the key holder's filter into a service.
    if let Err(e) = triton_kbs_keyd::sandbox::start_spawn_thread() {
        fatal::power_off(&e);
    }
    // Every runtime thread is a key holder thread from its start. None of them sets up the
    // network: this thread does, and it enters the same filter before it supervises.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(|| {
            if let Err(e) = triton_kbs_keyd::sandbox::enter_thread() {
                fatal::power_off(&Error::Io("seccomp".into(), e));
            }
        })
        .build();
    let runtime = match runtime {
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
    console!("triton-kbs-keyd: SEV-SNP guests run Linux only");
    std::process::exit(1);
}
