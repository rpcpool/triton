//! INSECURE TEST BUILD only: proves the service identities and sandboxes from the inside. The
//! test init starts itself under each service identity, through the supervisor's own start:
//! once with the identity alone, and once inside the Landlock rules and the seccomp filter of
//! that service. Each child tries what the service must not reach.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use triton_kbs_sandbox::console;

use sha2::{Digest as _, Sha256};
use triton_kbs_ipc::{Channel, Refusal, Request, Response};

use crate::confine::{self, User};
use crate::front::Link;
use crate::supervise::Service;
use crate::{Error, Result, admin, config, token, trustee};

/// The first argument that turns the test init into the probe child.
pub const ARG: &str = "confined-probe";
/// The evidence budget of the probe child's channel. It has no refill, so the count is exact:
/// a report under TCG takes longer than the release refill interval.
pub const PROBE_LIMITS: crate::front::Limits = crate::front::Limits {
    evidence_burst: 4,
    evidence_per_second: 0,
};
/// The test init's own path in the initrd.
const SELF: &str = "/sbin/triton-kbs-keyd";

/// One field of `/proc/<pid>/status`, with its whitespace collapsed.
fn field(status: &str, name: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "missing".into())
}

/// The pids of every process with a user address space, except `me`.
fn user_processes(me: u32) -> Vec<u32> {
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|pid| *pid != me)
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| s.contains("\nVmSize:"))
        })
        .collect();
    pids.sort_unstable();
    pids
}

fn token_key() -> PathBuf {
    Path::new(config::TOKEN_DIR).join(token::KEY_FILE)
}

fn token_cert() -> PathBuf {
    Path::new(config::TOKEN_DIR).join(token::CERT_FILE)
}

fn writer_key() -> PathBuf {
    admin::private_path(Path::new(config::ADMIN_DIR))
}

/// The paths that `user` reads, and the paths of the other identities that it must not open.
fn paths(user: User) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let state = PathBuf::from(config::STATE_DIR);
    let storage = trustee::storage_dir(&state);
    let store = PathBuf::from(config::KDS_STORE);
    let admin_pub = admin::public_path(Path::new(config::ADMIN_DIR));
    if user == confine::AS {
        (
            vec![
                token_key(),
                token_cert(),
                store,
                "/etc/trustee/as.json".into(),
            ],
            vec![writer_key(), state, storage],
        )
    } else if user == confine::KBS {
        (
            vec![
                token_cert(),
                admin_pub,
                trustee::resource_policy_path(&state),
                storage,
                "/etc/trustee/kbs.toml".into(),
            ],
            vec![token_key(), writer_key(), store],
        )
    } else if user == confine::WRITER {
        (vec![writer_key()], vec![token_key(), state, storage, store])
    } else {
        // The front owns no file.
        (
            vec![],
            vec![token_key(), writer_key(), state, storage, store],
        )
    }
}

/// The open descriptors of this process, without the one that lists them.
fn open_fds() -> Vec<i32> {
    let mut fds: Vec<i32> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| fs::read_link(e.path()).is_ok_and(|to| !to.ends_with("fd")))
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    fds.sort_unstable();
    fds
}

/// One raw frame to the key holder and its decoded answer.
fn ask(channel: &Channel, frame: &[u8]) -> std::result::Result<Response, String> {
    channel.send(frame).map_err(|e| format!("send: {e}"))?;
    let answer = channel
        .recv()
        .map_err(|e| format!("recv: {e}"))?
        .ok_or("the channel closed")?;
    Response::decode(&answer)
        .map(|(_, response)| response)
        .map_err(|e| format!("answer: {e}"))
}

/// Runs under the front's identity with the front's two descriptors. It checks that nothing
/// else came along and that the key holder answers only the typed requests. Returns a summary.
fn front_channel(args: &[String]) -> std::result::Result<String, String> {
    use std::os::fd::{BorrowedFd, FromRawFd as _, OwnedFd};
    let fd = |i: usize| -> std::result::Result<i32, String> {
        args.get(i)
            .and_then(|a| a.parse().ok())
            .ok_or_else(|| format!("no descriptor argument {i}"))
    };
    let (channel_fd, listener_fd) = (fd(0)?, fd(1)?);
    let mut want = vec![0, 1, 2, channel_fd, listener_fd];
    want.sort_unstable();
    let open = open_fds();
    if open != want {
        return Err(format!("open descriptors {open:?}, want {want:?}"));
    }
    // The listener is the bound public socket, and this identity cannot bind one itself.
    // SAFETY: the descriptor is open for the life of this process.
    let listener = unsafe { BorrowedFd::borrow_raw(listener_fd) };
    let local = listener
        .try_clone_to_owned()
        .map(std::net::TcpListener::from)
        .and_then(|l| l.local_addr())
        .map_err(|e| format!("listener: {e}"))?;
    if local.to_string() != config::LISTEN {
        return Err(format!("the listener is bound to {local}"));
    }
    for address in [config::LISTEN, "127.0.0.1:444"] {
        match std::net::TcpListener::bind(address) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
            other => return Err(format!("bind {address}: {:?}", other.map(drop))),
        }
    }

    // SAFETY: the key holder passed this descriptor to this process alone.
    let channel = Channel::new(unsafe { OwnedFd::from_raw_fd(channel_fd) });
    let wait = Some(std::time::Duration::from_secs(60));
    channel
        .set_timeouts(wait, wait)
        .map_err(|e| format!("timeouts: {e}"))?;
    let expect = |what: &str, frame: &[u8], refusal: Refusal| match ask(&channel, frame)? {
        Response::Refused(got) if got == refusal => Ok(()),
        other => Err(format!("{what}: {other:?}")),
    };
    let evidence = Request::Evidence { nonce: [0x5c; 32] }.encode(1);
    expect("evidence before a leaf", &evidence, Refusal::NoLeaf)?;
    // The key holder of this channel has no sender: both handoff requests get a refusal.
    expect(
        "handoff nonce",
        &Request::HandoffNonce.encode(2),
        Refusal::Unsupported,
    )?;
    let grant = Request::Grant(Box::new(triton_kbs_ipc::Grant {
        offer: vec![0x41; 512],
        report: vec![0; triton_kbs_ipc::MAX_REPORT],
        vcek: vec![0x30; 64],
        ..Default::default()
    }));
    expect("grant", &grant.encode(3), Refusal::Unsupported)?;
    match ask(&channel, &Request::Documents.encode(4))? {
        Response::Documents { genesis } => {
            triton_attest::GenesisRecord::from_json(&genesis).map_err(|e| e.to_string())?;
        }
        other => return Err(format!("documents: {other:?}")),
    }
    // A point that is not on the curve gets no certificate.
    let mut off_curve = [0u8; triton_kbs_ipc::PUBLIC_KEY_LEN];
    off_curve[0] = 4;
    let bad = Request::IssueLeaf {
        public_key: off_curve,
    };
    expect("a key off the curve", &bad.encode(5), Refusal::BadKey)?;

    use p384::elliptic_curve::sec1::ToSec1Point as _;
    use p384::pkcs8::EncodePublicKey as _;
    let key = crate::ratls::random_key().map_err(|e| e.to_string())?;
    let point = key.public_key().to_sec1_point(false);
    let public_key: [u8; triton_kbs_ipc::PUBLIC_KEY_LEN] = point
        .as_bytes()
        .try_into()
        .map_err(|_| "public key length".to_owned())?;
    let issue = Request::IssueLeaf { public_key };
    let binding = match ask(&channel, &issue.encode(6))? {
        Response::Leaf { leaf, binding, .. } => {
            let cmw =
                triton_attest::RaTlsEvidence::from_certificate(&leaf).map_err(|e| e.to_string())?;
            if cmw.binding != binding {
                return Err("the leaf carries another binding doc".into());
            }
            triton_attest::BindingDoc::from_canonical_json(&binding).map_err(|e| e.to_string())?
        }
        other => return Err(format!("leaf: {other:?}")),
    };
    let spki = key
        .public_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    if binding.tls_spki_sha256 != hex::encode(Sha256::digest(spki.as_bytes())) {
        return Err("the binding doc names another leaf key".into());
    }
    expect("a second leaf", &issue.encode(7), Refusal::AlreadyIssued)?;

    // Evidence flows until the budget is spent, then the key holder answers busy.
    let mut answered = 0;
    loop {
        match ask(&channel, &evidence)? {
            Response::Evidence { report, .. } if !report.is_empty() => answered += 1,
            Response::Refused(Refusal::Busy) if answered > 0 => break,
            other => return Err(format!("evidence {answered}: {other:?}")),
        }
        if answered > 64 {
            return Err(format!("{answered} evidence answers with no limit"));
        }
    }
    // A frame outside the protocol gets one refusal and ends the channel.
    let unknown = [triton_kbs_ipc::VERSION, 0x7f, 9, 0, 0, 0];
    expect("an unknown kind", &unknown, Refusal::Malformed)?;
    match channel.recv() {
        Ok(None) => {}
        other => return Err(format!("after a malformed frame: {other:?}")),
    }
    if ask(&channel, &evidence).is_ok() {
        return Err("the closed channel still answers".into());
    }
    Ok(format!(
        "only its channel and the listener, no bind; no evidence before a leaf, no handoff \
         without a sender, unknown kinds refused, one leaf for its key, {answered} evidence answers then busy, \
         closed after a malformed frame"
    ))
}

/// Opens a file for reading, or lists a directory.
fn open(path: &Path) -> std::io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
        fs::read_dir(path).map(drop)
    } else {
        fs::File::open(path).map(drop)
    }
}

/// The second argument of a child that runs inside the sandbox of its service.
const SANDBOXED: &str = "sandboxed";
/// TCP ports on loopback: the public port, the three services, and one that nothing uses.
const PORTS: [u16; 5] = [
    443,
    config::TRUSTEE_PORT,
    config::WRITER_PORT,
    config::AS_PORT,
    8082,
];

/// One system call with integer arguments. Returns the result, or the negative error number.
fn raw(nr: libc::c_long, a: u64, b: u64, c: u64) -> i64 {
    // SAFETY: each caller passes integers and null pointers, which the kernel checks.
    let rc = unsafe { libc::syscall(nr, a, b, c, 0u64, 0u64) };
    if rc < 0 {
        -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        rc
    }
}

/// The calls that the filter of every service answers with an error, and that error.
fn refused_calls() -> Vec<(&'static str, i64, i64)> {
    let eperm = -i64::from(libc::EPERM);
    let socket = |domain: i32, kind: i32| {
        raw(
            libc::SYS_socket,
            domain as u64,
            (kind | libc::SOCK_CLOEXEC) as u64,
            0,
        )
    };
    vec![
        (
            "ptrace",
            raw(libc::SYS_ptrace, libc::PTRACE_TRACEME as u64, 0, 0),
            eperm,
        ),
        (
            "process_vm_readv",
            raw(libc::SYS_process_vm_readv, 1, 0, 0),
            eperm,
        ),
        ("mount", raw(libc::SYS_mount, 0, 0, 0), eperm),
        ("umount2", raw(libc::SYS_umount2, 0, 0, 0), eperm),
        ("pivot_root", raw(libc::SYS_pivot_root, 0, 0, 0), eperm),
        ("kexec_load", raw(libc::SYS_kexec_load, 0, 0, 0), eperm),
        ("init_module", raw(libc::SYS_init_module, 0, 0, 0), eperm),
        (
            "finit_module",
            raw(libc::SYS_finit_module, u64::MAX, 0, 0),
            eperm,
        ),
        ("bpf", raw(libc::SYS_bpf, 0, 0, 0), eperm),
        (
            "perf_event_open",
            raw(libc::SYS_perf_event_open, 0, 0, 0),
            eperm,
        ),
        ("userfaultfd", raw(libc::SYS_userfaultfd, 0, 0, 0), eperm),
        (
            "io_uring_setup",
            raw(libc::SYS_io_uring_setup, 0, 0, 0),
            eperm,
        ),
        ("keyctl", raw(libc::SYS_keyctl, 0, 0, 0), eperm),
        ("add_key", raw(libc::SYS_add_key, 0, 0, 0), eperm),
        ("request_key", raw(libc::SYS_request_key, 0, 0, 0), eperm),
        ("unshare", raw(libc::SYS_unshare, 0, 0, 0), eperm),
        ("setns", raw(libc::SYS_setns, u64::MAX, 0, 0), eperm),
        (
            "a netlink socket",
            socket(libc::AF_NETLINK, libc::SOCK_RAW),
            eperm,
        ),
        (
            "a packet socket",
            socket(libc::AF_PACKET, libc::SOCK_RAW),
            eperm,
        ),
        (
            "a raw IP socket",
            socket(libc::AF_INET, libc::SOCK_RAW),
            eperm,
        ),
        (
            "a UDP socket",
            socket(libc::AF_INET, libc::SOCK_DGRAM),
            eperm,
        ),
        (
            "clone3",
            raw(libc::SYS_clone3, 0, 0, 0),
            -i64::from(libc::ENOSYS),
        ),
    ]
}

/// Tries to bind and to connect on every port of [`PORTS`]. A port outside `bind` or `connect`
/// must fail with a permission error. A port inside reaches the service that runs on it.
fn ports(bind: &[u16], connect: &[u16]) -> std::result::Result<String, String> {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    for port in PORTS {
        let got = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map(drop);
        let kind = got.as_ref().err().map(std::io::Error::kind);
        let want = if bind.contains(&port) {
            ErrorKind::AddrInUse
        } else {
            ErrorKind::PermissionDenied
        };
        if kind != Some(want) {
            return Err(format!("bind {port}: {got:?}"));
        }
        let got = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map(drop);
        let denied = got
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::PermissionDenied);
        if connect.contains(&port) != got.is_ok() || !(got.is_ok() || denied) {
            return Err(format!("connect {port}: {got:?}"));
        }
    }
    Ok(format!(
        "binds {bind:?} and connects to {connect:?} of {PORTS:?}"
    ))
}

/// Paths that no service may open, whatever their mode: Landlock alone refuses most of them.
fn outside(user: User) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = ["/", "/etc", "/dev/null", "/proc/self/status", "/sbin/tini"]
        .map(Into::into)
        .into();
    paths.push("/tmp".into());
    if user != confine::AS {
        paths.push(config::AS_CONFIG.into());
    }
    if user != confine::KBS {
        paths.push(config::KBS_CONFIG.into());
    }
    paths
}

/// Makes and removes one file in `dir`.
fn write_in(dir: &Path) -> std::io::Result<()> {
    let file = dir.join(".sandbox-probe");
    fs::File::create(&file)?;
    fs::remove_file(&file)
}

/// Makes and removes one entry under the open directory `dir`, and lists it.
fn write_under(dir: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, unlinkat};
    mkdirat(dir, ".sandbox-probe", Mode::RWXU)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let made = openat(dir, ".sandbox-probe", flags, Mode::empty())?;
    rustix::fs::Dir::read_from(&made)?.count();
    Ok(unlinkat(dir, ".sandbox-probe", AtFlags::REMOVEDIR)?)
}

/// Runs inside the sandbox of the service of `user`: its identity, its Landlock rules and the
/// seccomp filter that it inherits. Returns the exit code. A child of the front or the writer
/// then enters that program's own layer and ends at a call that kills it.
fn sandboxed(user: User, args: &[String]) -> i32 {
    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
    let name = user.name;
    let mut failures = 0;
    let mut fail = |what: String| {
        console!("triton-kbs-keyd: test: sandboxed {name}: FAILED: {what}");
        failures += 1;
    };
    // SAFETY: these calls take no argument and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if (uid, gid) != (user.id, user.id) {
        fail(format!("runs as {uid}:{gid}"));
    }
    let abi = triton_kbs_sandbox::fence::abi().unwrap_or(0);
    if abi < 6 {
        fail(format!(
            "Landlock ABI {abi}: the image kernel has 6 or later"
        ));
    }
    let rules = confine::rules(user, SELF);
    let mut denied = 0;
    let (_, foreign) = paths(user);
    for path in foreign.iter().chain(&outside(user)) {
        match open(path) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
            other => fail(format!("open {}: {other:?}", path.display())),
        }
    }
    // The writer reaches its index through the descriptor, as the state directory is closed.
    let index = match args.first().and_then(|a| a.parse().ok()) {
        // SAFETY: the key holder passed this descriptor to this process alone.
        Some(fd) if user == confine::WRITER && fd >= 3 => Some(unsafe { OwnedFd::from_raw_fd(fd) }),
        _ if user == confine::WRITER => return 2,
        _ => None,
    };
    let mut opened = 0;
    for path in &rules.read {
        match open(path) {
            Ok(()) => opened += 1,
            Err(e) => fail(format!("open {}: {e}", path.display())),
        }
        // A file that the service reads is no file that it writes.
        let dir = if path.is_dir() {
            path.as_path()
        } else {
            path.parent().unwrap_or(path)
        };
        match write_in(dir) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
            other => fail(format!("write in {}: {other:?}", dir.display())),
        }
    }
    for path in &rules.write {
        let wrote = match &index {
            Some(index) => write_under(index.as_fd()),
            None => open(path).and_then(|()| write_in(path)),
        };
        match wrote {
            Ok(()) => opened += 1,
            Err(e) => fail(format!("write in {}: {e}", path.display())),
        }
    }
    match ports(&rules.bind, &rules.connect) {
        Ok(summary) => console!("triton-kbs-keyd: test: sandboxed {name}: {summary}"),
        Err(why) => fail(why),
    }
    let calls = refused_calls();
    for (what, got, want) in &calls {
        if got != want {
            fail(format!("{what}: {got}, want {want}"));
        }
    }
    if failures > 0 {
        return 1;
    }
    console!(
        "triton-kbs-keyd: test: sandboxed {name}: Landlock ABI {abi}; {denied} opens and writes \
         outside its rules denied, {opened} of its own paths open; {} system calls refused",
        calls.len()
    );
    let own = match &index {
        Some(index) => own_layer_of_the_writer(index.as_fd()),
        None if user == confine::FRONT => own_layer_of_the_front(),
        None if user == confine::RELVERIFY => own_layer_of_the_verifier(),
        None => return 0,
    };
    match own {
        Ok(summary) => console!("triton-kbs-keyd: test: sandboxed {name}: own layer: {summary}"),
        Err(why) => {
            console!("triton-kbs-keyd: test: sandboxed {name}: FAILED: own layer: {why}");
            return 1;
        }
    }
    // A call outside the allow filter. The kernel kills this process here, and the parent
    // checks the signal. The verifier ends at a new socket, the others at an exec.
    if user == confine::RELVERIFY {
        let kind = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
        raw(libc::SYS_socket, libc::AF_UNIX as u64, kind, 0);
    } else {
        raw(libc::SYS_execve, 0, 0, 0);
    }
    3
}

/// Enters the release verifier's own rules and filter around a socket pair, as the verifier
/// does before it reads its question.
fn own_layer_of_the_verifier() -> std::result::Result<String, String> {
    use std::os::fd::AsRawFd as _;
    let (ours, theirs) = crate::front::pair().map_err(|e| format!("socket pair: {e}"))?;
    triton_kbs_sandbox::verifier::fence().map_err(|e| format!("Landlock: {e}"))?;
    let mut denied = 0;
    for path in [
        SELF,
        confine::RELVERIFY_BINARY,
        "/",
        "/dev/null",
        "/proc/self/status",
    ] {
        match open(Path::new(path)) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
            other => return Err(format!("open {path}: {other:?}")),
        }
    }
    let summary = ports(&[], &[])?;
    let fd = ours.as_raw_fd() as u32;
    // Both ends stay open to the end: a close-time check would be a call outside the list.
    let channel = std::mem::ManuallyDrop::new(Channel::new(ours));
    let _peer = std::mem::ManuallyDrop::new(theirs);
    triton_kbs_sandbox::verifier::seal(fd).map_err(|e| format!("seccomp: {e}"))?;
    channel.send(b"answer").map_err(|e| format!("send: {e}"))?;
    Ok(format!(
        "{denied} opens denied; {summary}; its socket still sends; any call outside its list \
         kills it"
    ))
}

/// Enters the front's own rules and filter, as the front does after its start.
fn own_layer_of_the_front() -> std::result::Result<String, String> {
    triton_kbs_front::sandbox::fence().map_err(|e| format!("Landlock: {e}"))?;
    let rules = triton_kbs_front::sandbox::rules();
    let summary = ports(&rules.bind, &rules.connect)?;
    triton_kbs_front::sandbox::seal().map_err(|e| format!("seccomp: {e}"))?;
    Ok(format!("{summary}; any call outside its list kills it"))
}

/// Enters the writer's own rules and filter, as the writer does after its start.
fn own_layer_of_the_writer(
    index: std::os::fd::BorrowedFd<'_>,
) -> std::result::Result<String, String> {
    triton_kbs_writer::sandbox::fence(index).map_err(|e| format!("Landlock: {e}"))?;
    // The admin key was readable for the start. It is closed now.
    match open(&writer_key()) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => return Err(format!("open the admin key: {other:?}")),
    }
    let rules = triton_kbs_writer::sandbox::rules();
    let summary = ports(&rules.bind, &rules.connect)?;
    triton_kbs_writer::sandbox::seal().map_err(|e| format!("seccomp: {e}"))?;
    write_under(index).map_err(|e| format!("index: {e}"))?;
    Ok(format!(
        "the admin key is closed, the index is open; {summary}; any call outside its list kills it"
    ))
}

/// Runs inside the child, under the service identity `name`. Returns the exit code.
fn child(name: &str, args: &[String]) -> i32 {
    let Some(user) = confine::SERVICES
        .iter()
        .map(|(_, user)| *user)
        .find(|user| user.name == name)
    else {
        return 2;
    };
    if args.first().map(String::as_str) == Some(SANDBOXED) {
        return sandboxed(user, &args[1..]);
    }
    let mut failures = 0;
    let mut fail = |what: String| {
        console!("triton-kbs-keyd: test: confined {name}: FAILED: {what}");
        failures += 1;
    };
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let ids = format!("{0} {0} {0} {0}", user.id);
    for (key, want) in [
        ("Uid", ids.as_str()),
        ("Gid", ids.as_str()),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapInh", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("CapEff", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
        ("CapAmb", "0000000000000000"),
    ] {
        let got = field(&status, key);
        if got != want {
            fail(format!("{key} is {got:?}, want {want:?}"));
        }
    }
    let mut core = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: getrlimit writes one rlimit into the live local.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) } != 0
        || core.rlim_cur != 0
        || core.rlim_max != 0
    {
        fail("RLIMIT_CORE is not 0".into());
    }

    // The key devices and every dm node: no read and no write.
    let mut devices = confine::key_devices(config::DATA_DEVICE.unwrap_or("/dev/vda"));
    devices.extend(
        fs::read_dir("/dev")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("dm-"))
            }),
    );
    let mut denied = 0;
    for path in &devices {
        for write in [false, true] {
            match fs::OpenOptions::new().read(true).write(write).open(path) {
                Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
                other => fail(format!(
                    "open {} (write {write}): {:?}",
                    path.display(),
                    other.map(drop)
                )),
            }
        }
    }
    let (allowed, foreign) = paths(user);
    for path in &foreign {
        match open(path) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied += 1,
            other => fail(format!("open {}: {other:?}", path.display())),
        }
    }
    for path in &allowed {
        if let Err(e) = open(path) {
            fail(format!("open {}: {e}", path.display()));
        }
    }

    // The memory of every other process: PID 1, the init (the parent) and the services.
    let me = std::process::id();
    let others = user_processes(me);
    let parent = std::os::unix::process::parent_id();
    // tini, the key holder and the four services.
    if !others.contains(&1) || !others.contains(&parent) || others.len() < 6 {
        fail(format!("saw only processes {others:?}"));
    }
    for pid in &others {
        let mem = format!("/proc/{pid}/mem");
        match fs::File::open(&mem) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
            other => fail(format!("open {mem}: {:?}", other.map(drop))),
        }
        let null = std::ptr::null_mut::<libc::c_void>();
        // SAFETY: PTRACE_ATTACH takes a pid and two unused arguments.
        let attached =
            unsafe { libc::ptrace(libc::PTRACE_ATTACH, *pid as libc::pid_t, null, null) };
        if attached != -1 {
            fail(format!("ptrace attached to {pid}"));
        }
    }
    if user == confine::FRONT {
        match front_channel(args) {
            Ok(summary) => console!("triton-kbs-keyd: test: confined front channel: {summary}"),
            Err(why) => fail(format!("channel: {why}")),
        }
    }
    if failures > 0 {
        return 1;
    }
    console!(
        "triton-kbs-keyd: test: confined {name}: uid {} alone, no groups, no capabilities, \
         no_new_privs; {denied} opens denied, {} of its own paths open, the memory of {} processes \
         denied",
        user.id,
        allowed.len(),
        others.len()
    );
    0
}

/// The probe child's exit code when the arguments ask for it, otherwise `None`.
pub fn child_probe() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    (args.next().as_deref() == Some(ARG)).then(|| {
        let name = args.next().unwrap_or_default();
        child(&name, &args.collect::<Vec<_>>())
    })
}

/// A stand-in for the guest device, open to all until [`confine::lock_dev`] runs. TCG has no SNP.
pub fn guest_device_stand_in() -> Result<()> {
    use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
    let path = crate::sev_guest::DEVICE;
    if Path::new(path).exists() {
        return Ok(());
    }
    let io = |e: rustix::io::Errno| Error::Io(path.into(), e.into());
    let all = Mode::from_raw_mode(0o666);
    mknodat(CWD, path, FileType::CharacterDevice, all, makedev(1, 3)).map_err(io)?;
    rustix::fs::chmod(path, all).map_err(io)
}

/// Checks from the init that each running service has its identity and cannot be dumped.
/// The pid of the running service `binary`.
pub fn pid_of(binary: &str) -> Option<u32> {
    user_processes(std::process::id())
        .into_iter()
        .find(|pid| fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p == Path::new(binary)))
}

fn running(binary: &str, user: User) -> Result<()> {
    let bad = |why: String| Error::Supervise(format!("test probe: {binary}: {why}"));
    let pid = pid_of(binary).ok_or_else(|| bad("not running".into()))?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| Error::Io(format!("/proc/{pid}/status"), e))?;
    let ids = format!("{0} {0} {0} {0}", user.id);
    for (key, want) in [
        ("Uid", ids.as_str()),
        ("Gid", ids.as_str()),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapPrm", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
        ("Seccomp", "2"),
    ] {
        let got = field(&status, key);
        if got != want {
            return Err(bad(format!("{key} is {got:?}, want {want:?}")));
        }
    }
    // Two filters come from the key holder. The front and the writer add two of their own.
    let own = user == confine::FRONT || user == confine::WRITER;
    let want = if own { 4 } else { 2 };
    let filters: u32 = field(&status, "Seccomp_filters").parse().unwrap_or(0);
    if filters != want {
        return Err(bad(format!("{filters} seccomp filters, want {want}")));
    }
    // The kernel gives the /proc files of a process that cannot be dumped to root.
    let owner = fs::metadata(format!("/proc/{pid}/environ"))
        .map_err(|e| Error::Io(format!("/proc/{pid}/environ"), e))?
        .uid();
    if owner != 0 {
        return Err(bad(format!(
            "can be dumped: /proc/{pid} belongs to {owner}"
        )));
    }
    console!(
        "triton-kbs-keyd: test: {binary} runs as {} (uid {}) under {filters} seccomp filters and \
         cannot be dumped",
        user.name,
        user.id
    );
    Ok(())
}

/// Checks every running service, then runs the probe child under each identity. The child under
/// the front's identity gets `link`: a channel of its own and the listener.
pub async fn probe(link: std::sync::Arc<Link>) -> Result<()> {
    let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map_err(|e| Error::Io("ptrace_scope".into(), e))?;
    if scope.trim() != "3" {
        return Err(Error::Supervise(format!(
            "test probe: ptrace scope {scope:?}"
        )));
    }
    for (binary, user) in confine::supervised() {
        running(binary, user)?;
    }
    for (_, user) in confine::SERVICES {
        let argv = vec![SELF.to_owned(), ARG.to_owned(), user.name.to_owned()];
        let mut service = Service::with_user(argv, user);
        if user == confine::FRONT {
            service = service.linked(link.clone());
        }
        let io = |e| Error::Io(format!("confined probe as {}", user.name), e);
        let status = service.start().map_err(io)?.wait().await.map_err(io)?;
        if !status.success() {
            return Err(Error::Supervise(format!(
                "test probe: confined {}: {status}",
                user.name
            )));
        }
    }
    console!("triton-kbs-keyd: test: confined probes passed");
    for (_, user) in confine::SERVICES {
        let argv = [SELF, ARG, user.name, SANDBOXED].map(str::to_owned).into();
        let io = |e| Error::Io(format!("sandboxed probe as {}", user.name), e);
        let service = Service::as_service(argv, user);
        let status = service.start().map_err(io)?.wait().await.map_err(io)?;
        // The front, the writer and the verifier end at a call that their own allow filter kills.
        use std::os::unix::process::ExitStatusExt as _;
        let own = [confine::FRONT, confine::WRITER, confine::RELVERIFY].contains(&user);
        let passed = if own {
            status.signal() == Some(libc::SIGSYS)
        } else {
            status.success()
        };
        if !passed {
            return Err(Error::Supervise(format!(
                "test probe: sandboxed {}: {status}",
                user.name
            )));
        }
        if own {
            console!(
                "triton-kbs-keyd: test: sandboxed {}: killed by SIGSYS at a call outside its list",
                user.name
            );
        }
    }
    console!("triton-kbs-keyd: test: sandboxed probes passed");
    Ok(())
}
