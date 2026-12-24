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
    mounts::wait_for(device, &mounts::System)?;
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

#[cfg(target_os = "linux")]
fn serve(
    runtime: &tokio::runtime::Runtime,
    disk: std::sync::Arc<triton_kbs_keyd::disk::Dm>,
    services: Vec<triton_kbs_keyd::supervise::Service>,
    mode: triton_kbs_keyd::boot::BootMode,
    series: Option<String>,
) -> triton_kbs_keyd::Result<std::convert::Infallible> {
    use std::sync::Arc;

    use triton_kbs_keyd::boot::{self, Blank, BootMode, Header};
    use triton_kbs_keyd::disk::Storage as _;
    use triton_kbs_keyd::endorse::{self, Endorsed};
    use triton_kbs_keyd::seal::Role;
    use triton_kbs_keyd::sev_guest::SevGuest;
    use triton_kbs_keyd::{
        Error, admin, config, confine, fatal, front, handoff, keys, mounts, ratls, sandbox,
        supervise, token, trustee,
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
    let min_tcb = triton_attest::tcb::floor(reports.product());
    if matches!(header, Header::Blank) && mode != BootMode::Receive {
        boot::check_genesis_tag(config::RELEASE, mode == BootMode::GenesisPrerelease)?;
    }
    let blank = match mode {
        BootMode::Receive => Blank::Receive,
        BootMode::Serve | BootMode::GenesisPrerelease => Blank::Genesis(series.as_deref()),
    };
    let boot::Booted {
        contents, origin, ..
    } = boot::start(
        disk.as_ref(),
        &header,
        guest.as_ref(),
        &me,
        config::RELEASE,
        &min_tcb,
        blank,
    )?;
    console!(
        "triton-kbs-keyd: {} {contents:?}: {origin:?}",
        config::RELEASE
    );
    let rules = handoff::Rules::compiled(roots.clone())?;
    // Each change of the role unseals the contents again. No part of the key holder keeps a copy of TMK.
    let sealed = Arc::new(handoff::OnDisk {
        disk: disk.clone(),
        psp: guest.clone(),
        me,
        min_tcb,
        on_unknown: |e| fatal::power_off(e),
    });
    let role = contents.role;
    let tmk = match &role {
        Role::Receiving(key) => {
            let station =
                handoff::receive::Station::start(rules, key.clone(), sealed, reports, series)?;
            confine::lock_dev(mounts::data_device(config::DATA_DEVICE)?)?;
            let names = config::receive_names()?;
            return Err(handoff::receive::serve(runtime, services, station, &names));
        }
        Role::Holding(tmk) | Role::Granted(tmk) => tmk,
    };

    let dir = disk.state_dir();
    let genesis = boot::load_genesis(dir, tmk)?;
    boot::check_series(&genesis, series.as_deref())?;
    // The leaf names and the ticket audience come from the genesis doc, never from the host.
    let names = config::server_names(&genesis.series)?;
    let services = supervise::name_audience(services, names.audience()?);
    console!("triton-kbs-keyd: genesis {}", hex::encode(genesis.hash()?));
    console!("triton-kbs-keyd: series {}", genesis.series);
    if matches!(role, Role::Holding(_)) {
        // What an accepted handoff left behind.
        handoff::stream::clear(dir)?;
    }
    let keys = keys::DerivedKeys::derive(tmk);
    // A disk that gave the identity away serves reads and takes no write.
    let switch = supervise::Switch::new(&services, matches!(role, Role::Granted(_)));
    let sender = handoff::Sender::start(rules, &role, sealed, reports.clone(), switch.clone())?;
    // Nothing below needs TMK. Dropping the Zeroizing copy wipes it.
    drop(role);
    let issuer = ratls::Issuer::new(&keys, config::RELEASE, &names)?;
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
    // The issuer keeps the CA key. The token, registry and storage keys end here.
    drop(keys);
    let reports: Arc<dyn triton_kbs_keyd::snp::ReportSource> = reports;
    let context = front::Context::new(
        issuer,
        reports,
        roots,
        genesis.canonical_json()?,
        front::Limits::default(),
    )
    .with_handoff(sender);
    // The key holder binds both ports and never accepts on them. Each front gets the sockets.
    let (public, handoff) = (config::LISTEN, config::HANDOFF_LISTEN);
    let link = Arc::new(front::Link::bind(public, handoff, Arc::new(context))?);
    let services = supervise::link_front(services, link)?;
    // The network is up and the listeners are bound. This thread needs no network call again.
    sandbox::enter_thread().map_err(|e| Error::Io("seccomp".into(), e))?;
    console!("triton-kbs-keyd: the key holder makes no network call from here on");
    Err(runtime.block_on(supervise::run_all(services, switch)))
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
