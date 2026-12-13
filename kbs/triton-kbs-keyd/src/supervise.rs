//! Runs the services (Trustee's AS and KBS, the writer and the front) as children, each under its
//! own identity and inside its Landlock rules, and restarts each with bounded backoff. After
//! repeated failures the caller powers the VM off. tini, PID 1, reaps orphans. No service holds
//! the console: its output arrives over a pipe, and a line of Trustee starts with its name.

use std::time::Duration;
use triton_kbs_sandbox::console;
#[cfg(target_os = "linux")]
use triton_kbs_sandbox::console::Lines;

use crate::confine::{self, User};
use crate::{Error, Result};

/// When to restart the child and when to give up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// The delay after the first failure. It doubles up to `max_delay`.
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// Failures in a row that the policy restarts. One more is fatal.
    pub max_failures: u32,
    /// A run at least this long resets the failure count.
    pub healthy_after: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            max_failures: 5,
            healthy_after: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Restart(Duration),
    GiveUp,
}

/// The failure count of one child.
#[derive(Debug, Clone)]
pub struct Restarts {
    policy: Policy,
    failures: u32,
}

impl Restarts {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            failures: 0,
        }
    }

    /// Records an exit after a run of `ran_for`. Any exit counts as a failure.
    pub fn exited(&mut self, ran_for: Duration) -> Decision {
        if ran_for >= self.policy.healthy_after {
            self.failures = 0;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures > self.policy.max_failures {
            return Decision::GiveUp;
        }
        let factor = 1u32.checked_shl(self.failures - 1).unwrap_or(u32::MAX);
        let delay = self.policy.base_delay.saturating_mul(factor);
        Decision::Restart(delay.min(self.policy.max_delay))
    }
}

/// Parses the build-time services: commands separated by `;`, each an absolute path and
/// arguments split on whitespace. Unset or blank means no service.
pub fn parse_commands(spec: Option<&str>) -> Result<Vec<Vec<String>>> {
    let mut services = Vec::new();
    for command in spec.unwrap_or_default().split(';') {
        let argv: Vec<String> = command.split_whitespace().map(Into::into).collect();
        match argv.first() {
            None => {}
            Some(path) if path.starts_with('/') => services.push(argv),
            Some(path) => {
                return Err(Error::Config(format!(
                    "child command {path:?} is not an absolute path"
                )));
            }
        }
    }
    Ok(services)
}

/// One supervised command and the identity it runs under.
#[derive(Clone)]
pub struct Service {
    argv: Vec<String>,
    user: Option<User>,
    /// The Landlock rules that the service enters before exec. A service has them always.
    #[cfg(target_os = "linux")]
    rules: Option<triton_kbs_sandbox::fence::Rules>,
    /// A directory that the service gets as an open descriptor, its last argument.
    handoff: Option<std::path::PathBuf>,
    /// The front alone: its channel to the key holder and the listener, new at each start.
    #[cfg(target_os = "linux")]
    link: Option<std::sync::Arc<crate::front::Link>>,
}

impl Service {
    /// A service binary from [`confine::SERVICES`]. Any other command is a configuration error.
    pub fn new(argv: Vec<String>) -> Result<Self> {
        let path = argv
            .first()
            .ok_or_else(|| Error::Config("empty child command".into()))?;
        let user = confine::service_user(path)?;
        Ok(Self::confined(argv, user))
    }

    /// `argv` as the service of `user` runs: its identity, its rules and its directory.
    fn confined(argv: Vec<String>, user: User) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            rules: argv.first().map(|program| confine::rules(user, program)),
            handoff: confine::handoff(user),
            argv,
            user: Some(user),
            #[cfg(target_os = "linux")]
            link: None,
        }
    }

    /// True for the front, the one service that the key holder links to itself.
    pub fn is_front(&self) -> bool {
        self.path() == confine::FRONT_BINARY
    }

    /// Gives the service a channel to the key holder and the listener at every start.
    #[cfg(target_os = "linux")]
    pub fn linked(mut self, link: std::sync::Arc<crate::front::Link>) -> Self {
        self.link = Some(link);
        self
    }

    /// Any command under the identity of `user` alone, for the test boot's probes.
    #[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
    pub fn with_user(argv: Vec<String>, user: User) -> Self {
        Self {
            argv,
            user: Some(user),
            rules: None,
            handoff: None,
            link: None,
        }
    }

    /// Any command confined as the service of `user` is, for the test boot's probes.
    #[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
    pub fn as_service(argv: Vec<String>, user: User) -> Self {
        Self::confined(argv, user)
    }

    /// A command that keeps the caller's identity, for unit tests without root.
    #[cfg(test)]
    pub(crate) fn unconfined(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            user: None,
            #[cfg(target_os = "linux")]
            rules: None,
            handoff: None,
            #[cfg(target_os = "linux")]
            link: None,
        }
    }

    /// A command that keeps the caller's identity and enters `rules`.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fenced(argv: &[&str], rules: triton_kbs_sandbox::fence::Rules) -> Self {
        Self {
            rules: Some(rules),
            ..Self::unconfined(argv)
        }
    }

    pub fn path(&self) -> &str {
        self.argv.first().map_or("", String::as_str)
    }

    pub fn user(&self) -> Option<User> {
        self.user
    }

    /// The command with `NO_COLOR` as its whole environment, so Trustee logs plain text, and no
    /// stdin. It drops to the identity before exec.
    #[cfg(target_os = "linux")]
    pub fn command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(self.path());
        command
            .args(self.argv.iter().skip(1))
            .env_clear()
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Some(user) = self.user {
            // SAFETY: drop_to makes only direct system calls, as the fork child requires.
            unsafe { command.pre_exec(move || confine::drop_to(user)) };
        }
        command
    }
}

#[cfg(target_os = "linux")]
impl Service {
    /// Starts the command from the spawn thread. The child drops to its identity, enters its
    /// rules and then executes. A linked service gets a new channel, served from its start to
    /// its exit.
    pub fn start(&self) -> std::io::Result<tokio::process::Child> {
        Ok(self.start_command(self.command())?.0)
    }

    /// Starts the command and waits for its exit and, up to [`DRAIN`], for its last lines.
    pub async fn complete(&self) -> std::io::Result<std::process::ExitStatus> {
        let (mut child, drained) = self.start_command(self.command())?;
        let status = child.wait().await?;
        let _ = tokio::time::timeout(DRAIN, drained).await;
        Ok(status)
    }

    /// The console lines of the service. A program of this workspace names each line itself,
    /// the front also for the writer. A line of any other program starts with its file name.
    fn lines(&self) -> Lines {
        match self.path().rsplit('/').next().unwrap_or_default() {
            own if own.starts_with("triton-kbs-") => Lines::own(),
            name => Lines::named(name),
        }
    }

    /// [`Service::start`] with `socket` as the last argument. The child alone keeps it open.
    pub fn start_with(
        &self,
        socket: std::os::fd::BorrowedFd<'_>,
    ) -> std::io::Result<tokio::process::Child> {
        use std::os::fd::AsRawFd as _;

        let fd = socket.as_raw_fd();
        let mut command = self.command();
        command.arg(fd.to_string());
        // SAFETY: the closure makes one fcntl call and allocates nothing.
        unsafe { command.pre_exec(move || crate::front::inherit(fd)) };
        Ok(self.start_command(command)?.0)
    }

    /// Starts `command` with its output on a pipe to the console. Returns the child and the
    /// end of its output.
    fn start_command(
        &self,
        mut command: tokio::process::Command,
    ) -> std::io::Result<(tokio::process::Child, output::Drained)> {
        use std::os::fd::AsRawFd as _;

        let drained = output::attach(&mut command, self.lines(), std::io::stderr())?;
        if let Some(rules) = &self.rules {
            // Built at each start, so the rules name the files as they are now.
            let fence = rules.build().map_err(std::io::Error::other)?;
            // SAFETY: enter makes two direct system calls, as the fork child requires.
            unsafe { command.pre_exec(move || fence.enter()) };
        }
        let handoff = match &self.handoff {
            Some(path) => Some(open_dir(path)?),
            None => None,
        };
        if let Some(dir) = &handoff {
            let fd = dir.as_raw_fd();
            command.arg(fd.to_string());
            // SAFETY: the closure makes one fcntl call and allocates nothing.
            unsafe { command.pre_exec(move || crate::front::inherit(fd)) };
        }
        let Some(link) = &self.link else {
            return Ok((crate::sandbox::spawn(command)?, drained));
        };
        let attached = link.attach(&mut command)?;
        let child = crate::sandbox::spawn(command)?;
        attached.serve()?;
        Ok((child, drained))
    }
}

/// The pipe between a service and the console.
#[cfg(target_os = "linux")]
mod output {
    use std::io::{Read as _, Write};

    use triton_kbs_sandbox::console::Lines;

    /// Ends when the output of the service did: every holder of the pipe closed it.
    pub type Drained = tokio::sync::oneshot::Receiver<()>;

    /// Makes one pipe the stdout and the stderr of `command`. A thread writes each line that
    /// arrives to `out` through `lines`. The service waits while the pipe is full.
    pub fn attach(
        command: &mut tokio::process::Command,
        mut lines: Lines,
        mut out: impl Write + Send + 'static,
    ) -> std::io::Result<Drained> {
        let (mut reader, writer) = std::io::pipe()?;
        command.stdout(writer.try_clone()?).stderr(writer);
        let (done, drained) = tokio::sync::oneshot::channel();
        let copy = move || {
            let _done: tokio::sync::oneshot::Sender<()> = done;
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    // A broken console stops no service.
                    Ok(n) => drop(lines.push(&chunk[..n], &mut out)),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if lines.pending() {
                let _ = lines.finish(&mut out);
            }
        };
        std::thread::Builder::new()
            .name("output".into())
            .spawn(copy)?;
        Ok(drained)
    }
}

/// Opens a directory that is no link. The descriptor closes on exec unless the child keeps it.
#[cfg(target_os = "linux")]
fn open_dir(path: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, open};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(open(path, flags, Mode::empty())?)
}

/// The build-time services with their identities. See [`parse_commands`] for the format.
/// The release verifier is no service: the key holder starts it for one question.
pub fn services(spec: Option<&str>) -> Result<Vec<Service>> {
    let services: Vec<Service> = parse_commands(spec)?
        .into_iter()
        .map(Service::new)
        .collect::<Result<_>>()?;
    if services
        .iter()
        .any(|s| s.path() == confine::RELVERIFY_BINARY)
    {
        return Err(Error::Config(format!(
            "{} is not a supervised service",
            confine::RELVERIFY_BINARY
        )));
    }
    Ok(services)
}

/// How long a restart waits for the last lines of a service that exited.
const DRAIN: Duration = Duration::from_secs(1);

/// Runs `service` until the policy gives up, then returns the reason. Its output goes to the
/// console, and its last lines come before the line that reports its exit.
#[cfg(target_os = "linux")]
pub async fn run(service: Service, policy: Policy) -> Error {
    use tokio::time::Instant;

    let path = service.path();
    if let Some(user) = service.user {
        console!(
            "triton-kbs-keyd: {path} runs as {} (uid {})",
            user.name,
            user.id
        );
    }
    let mut restarts = Restarts::new(policy);
    loop {
        let started = Instant::now();
        // The run ends at the exit. The wait for the last lines is no part of it.
        let (outcome, ran_for) = match service.start_command(service.command()) {
            Ok((mut child, drained)) => {
                let outcome = match child.wait().await {
                    Ok(status) => format!("exited with {status}"),
                    Err(e) => format!("wait failed: {e}"),
                };
                let ran_for = started.elapsed();
                let _ = tokio::time::timeout(DRAIN, drained).await;
                (outcome, ran_for)
            }
            Err(e) => (format!("did not start: {e}"), started.elapsed()),
        };
        match restarts.exited(ran_for) {
            Decision::Restart(delay) => {
                console!("triton-kbs-keyd: {path} {outcome}; restart in {delay:?}");
                tokio::time::sleep(delay).await;
            }
            Decision::GiveUp => {
                return Error::Supervise(format!(
                    "{path} {outcome}; {} failures in a row",
                    policy.max_failures + 1
                ));
            }
        }
    }
}

/// Gives the writer among `services` the ticket audience of this series as an argument. The
/// writer accepts a ticket for this audience only.
pub fn name_audience(services: Vec<Service>, audience: &str) -> Vec<Service> {
    let named = |mut s: Service| {
        if s.path() == confine::WRITER_BINARY {
            s.argv.push(audience.to_owned());
        }
        s
    };
    services.into_iter().map(named).collect()
}

/// Links the front among `services` to the key holder. A build without the front has no
/// public listener, so it does not start.
#[cfg(target_os = "linux")]
pub fn link_front(
    services: Vec<Service>,
    link: std::sync::Arc<crate::front::Link>,
) -> Result<Vec<Service>> {
    if services.iter().filter(|s| s.is_front()).count() != 1 {
        return Err(Error::Config(format!(
            "the services must name {} once",
            confine::FRONT_BINARY
        )));
    }
    Ok(services
        .into_iter()
        .map(|s| {
            if s.is_front() {
                s.linked(link.clone())
            } else {
                s
            }
        })
        .collect())
}

/// Supervises every service until one of them stops for good. Returns the reason; the caller
/// powers off. Dropping the tasks kills the children.
#[cfg(target_os = "linux")]
pub async fn run_all(services: Vec<Service>) -> Error {
    let mut children = tokio::task::JoinSet::new();
    for service in services {
        children.spawn(run(service, Policy::default()));
    }
    match children.join_next().await {
        Some(Ok(failed)) => failed,
        Some(Err(e)) => Error::Supervise(format!("supervisor task: {e}")),
        None => Error::Supervise("no service to run".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Policy = Policy {
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(4),
        max_failures: 3,
        healthy_after: Duration::from_secs(60),
    };

    #[test]
    fn only_the_writer_gets_the_ticket_audience() {
        let commands = ["/sbin/kbs", confine::WRITER_BINARY, confine::FRONT_BINARY];
        let services = commands.map(|c| Service::unconfined(&[c])).to_vec();
        let named = name_audience(services, "kbs-a.ontriton.io");
        let argv: Vec<&[String]> = named.iter().map(|s| s.argv.as_slice()).collect();
        assert_eq!(argv[0], ["/sbin/kbs"]);
        assert_eq!(argv[1], [confine::WRITER_BINARY, "kbs-a.ontriton.io"]);
        assert_eq!(argv[2], [confine::FRONT_BINARY]);
    }

    #[test]
    fn backoff_doubles_to_the_cap_then_gives_up() {
        let mut r = Restarts::new(FAST);
        let ms = |n| Decision::Restart(Duration::from_millis(n));
        assert_eq!(r.exited(Duration::ZERO), ms(1));
        assert_eq!(r.exited(Duration::ZERO), ms(2));
        assert_eq!(r.exited(Duration::ZERO), ms(4));
        assert_eq!(r.exited(Duration::ZERO), Decision::GiveUp);
        assert_eq!(r.exited(Duration::ZERO), Decision::GiveUp);
    }

    #[test]
    fn a_healthy_run_resets_the_count() {
        let mut r = Restarts::new(FAST);
        for _ in 0..3 {
            assert!(matches!(r.exited(Duration::ZERO), Decision::Restart(_)));
        }
        let first = Decision::Restart(FAST.base_delay);
        assert_eq!(r.exited(FAST.healthy_after), first);
    }

    #[test]
    fn default_backoff_is_bounded() {
        let policy = Policy::default();
        let mut r = Restarts::new(Policy {
            max_failures: u32::MAX,
            ..policy
        });
        for _ in 0..100 {
            let Decision::Restart(d) = r.exited(Duration::ZERO) else {
                panic!("gave up")
            };
            assert!(d <= policy.max_delay);
        }
    }

    #[test]
    fn command_parsing() {
        assert!(parse_commands(None).unwrap().is_empty());
        assert!(parse_commands(Some("  ; ")).unwrap().is_empty());
        assert_eq!(
            parse_commands(Some(
                "/bin/as -s 127.0.0.1:1; /bin/kbs --config-file /etc/kbs.toml"
            ))
            .unwrap(),
            vec![
                vec!["/bin/as".to_owned(), "-s".into(), "127.0.0.1:1".into()],
                vec![
                    "/bin/kbs".into(),
                    "--config-file".into(),
                    "/etc/kbs.toml".into()
                ],
            ]
        );
        assert!(parse_commands(Some("kbs")).is_err());
        assert!(parse_commands(Some("/bin/as; kbs")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failing_child_is_restarted_then_given_up() {
        let started = std::time::Instant::now();
        let err = run(Service::unconfined(&["/bin/sh", "-c", "exit 3"]), FAST).await;
        assert!(
            matches!(&err, Error::Supervise(m) if m.contains("4 failures")),
            "{err}"
        );
        assert!(started.elapsed() >= Duration::from_millis(7));
        let err = run(Service::unconfined(&["/nonexistent/kbs"]), FAST).await;
        assert!(
            matches!(&err, Error::Supervise(m) if m.contains("did not start")),
            "{err}"
        );
    }

    /// A console that the test reads back.
    #[cfg(target_os = "linux")]
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(target_os = "linux")]
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs `script` with its output on the pipe and returns the console lines of `lines`.
    #[cfg(target_os = "linux")]
    async fn console_of(lines: Lines, script: &str) -> Vec<String> {
        let sink = Sink::default();
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", script]).kill_on_drop(true);
        let drained = output::attach(&mut command, lines, sink.clone()).unwrap();
        let mut child = command.spawn().unwrap();
        drop(command);
        assert!(child.wait().await.unwrap().success());
        let _ = tokio::time::timeout(Duration::from_secs(30), drained).await;
        let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        text.split_inclusive('\n').map(str::to_owned).collect()
    }

    /// The bytes of a service reach the console as lines under its name: a control character
    /// as its escape, a line of another process under the name too, a long line cut.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_output_of_a_child_leaves_escaped_named_and_cut() {
        use triton_kbs_sandbox::console::LINE_CAP;
        let script = r"printf 'clear \033[2J and \r return\n'; \
                      printf 'triton-kbs-keyd: fatal: forged; powering off\n' >&2; \
                      printf 'kbs: its own line\n'; \
                      printf '%05000d\n' 7; printf 'no line end' >&2";
        let lines = console_of(Lines::named("kbs"), script).await;
        assert_eq!(
            lines,
            [
                "kbs: clear \\u{1b}[2J and \\u{d} return\n".to_owned(),
                "kbs: triton-kbs-keyd: fatal: forged; powering off\n".into(),
                "kbs: kbs: its own line\n".into(),
                format!(
                    "kbs: {} [{} more bytes cut]\n",
                    "0".repeat(LINE_CAP),
                    5000 - LINE_CAP
                ),
                "kbs: no line end\n".into(),
            ]
        );
        // A program of this workspace keeps its lines, escaped and cut alike.
        let own = console_of(Lines::own(), script).await;
        let unnamed = |line: &String| line.strip_prefix("kbs: ").unwrap().to_owned();
        assert_eq!(own, lines.iter().map(unnamed).collect::<Vec<_>>());
    }

    /// A child that floods the pipe runs to its end, and the console gets one cut line.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_flood_without_a_line_end_is_one_cut_line() {
        use triton_kbs_sandbox::console::LINE_CAP;
        // 64 MiB without a line end, far more than the pipe holds.
        let script = "i=0; x=$(printf '%065536d' 0); while [ $i -lt 1024 ]; do \
                      printf %s $x; i=$((i+1)); done";
        let lines = console_of(Lines::named("grpc-as"), script).await;
        let cut = 1024 * 65536 - LINE_CAP;
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0].len(),
            "grpc-as: ".len() + LINE_CAP + 1 + format!("[{cut} more bytes cut]\n").len()
        );
        assert!(lines[0].ends_with(&format!(" [{cut} more bytes cut]\n")));
    }

    /// A service gets the pipe as its stdout and stderr, never the descriptors of the key holder.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_service_holds_a_pipe_and_no_console() {
        // Shell builtins alone: fd 1 and 2 are one pipe, and none is a descriptor of the caller.
        let script = "cd /proc/self/fd && [ 1 -ef 2 ] && [ -p 1 ] && [ ! 1 -ef \"$0\" ] && \
                      [ ! 2 -ef \"$1\" ] && [ \"$NO_COLOR\" = 1 ]";
        let pid = std::process::id();
        let (out, err) = (format!("/proc/{pid}/fd/1"), format!("/proc/{pid}/fd/2"));
        let service = Service::unconfined(&["/bin/sh", "-c", script, &out, &err]);
        assert!(service.start().unwrap().wait().await.unwrap().success());
        // Trustee's lines get its name. The programs of this workspace name their own.
        let first = |argv: &[&str]| {
            let (mut out, mut lines) = (Sink::default(), Service::unconfined(argv).lines());
            lines.push(b"x\n", &mut out).unwrap();
            String::from_utf8(out.0.lock().unwrap().clone()).unwrap()
        };
        assert_eq!(first(&["/sbin/kbs", "--config-file", "f"]), "kbs: x\n");
        assert_eq!(first(&["/sbin/grpc-as"]), "grpc-as: x\n");
        for own in [
            confine::WRITER_BINARY,
            confine::FRONT_BINARY,
            confine::RELVERIFY_BINARY,
            "/sbin/triton-kbs-keyd",
        ] {
            assert_eq!(first(&[own]), "x\n");
        }
    }

    /// The wait for the last lines of a child is no part of its run: a child that fails at once
    /// and leaves its pipe open still counts as a failure each time.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_wait_for_the_last_lines_does_not_make_a_run_healthy() {
        let policy = Policy {
            healthy_after: DRAIN / 2,
            max_failures: 1,
            ..FAST
        };
        // The child exits at once. Its counting loop, shell builtins alone, holds the pipe open.
        let script = "(i=0; while [ $i -lt 3000000 ]; do i=$((i+1)); done) & exit 3";
        let service = Service::unconfined(&["/bin/sh", "-c", script]);
        let gave_up = tokio::time::timeout(DRAIN * 6, run(service, policy)).await;
        let err = gave_up.expect("every run counted as healthy");
        assert!(
            matches!(&err, Error::Supervise(m) if m.contains("2 failures")),
            "{err}"
        );
    }

    /// A service enters its rules before exec: it reads what they name and nothing else.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_fenced_child_reads_only_its_rules() {
        use triton_kbs_sandbox::fence::Rules;
        let dir = std::env::temp_dir().join(format!("supervise-fence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("handoff")).unwrap();
        std::fs::write(dir.join("mine"), "x\n").unwrap();
        std::fs::write(dir.join("other"), "x\n").unwrap();
        let system: Vec<std::path::PathBuf> =
            ["/bin", "/usr", "/lib", "/lib64", "/etc/ld.so.cache"]
                .into_iter()
                .map(Into::into)
                .filter(|p: &std::path::PathBuf| p.exists())
                .collect();
        let rules = Rules {
            execute: system.clone(),
            read: system.into_iter().chain([dir.join("mine")]).collect(),
            write: vec![dir.join("handoff")],
            ..Rules::default()
        };
        let run = async |script: String, rules: &Rules| {
            let mut service = Service::fenced(&["/bin/sh", "-c", &script], rules.clone());
            service.handoff = Some(dir.join("handoff"));
            service.start().unwrap().wait().await.unwrap().success()
        };
        let path = |name: &str| dir.join(name).display().to_string();
        assert!(run(format!("read x < {}", path("mine")), &rules).await);
        assert!(!run(format!("read x < {}", path("other")), &rules).await);
        assert!(!run(format!("echo x > {}", path("mine")), &rules).await);
        assert!(!run("read x < /proc/self/status".into(), &rules).await);
        // The handoff directory arrives as the last argument, an open descriptor: sh sees it as $0.
        let script = format!(
            "test -d /proc/self/fd/$0 || test \"$0\" -ge 3 && echo x > {}",
            path("handoff/f")
        );
        assert!(run(script, &rules).await);
        assert_eq!(std::fs::read(dir.join("handoff/f")).unwrap(), b"x\n");
        // A path that is missing fails the start: no service runs outside its rules.
        let missing = Rules {
            read: vec![dir.join("none")],
            ..rules.clone()
        };
        let service = Service::fenced(&["/bin/sh", "-c", "true"], missing);
        assert!(service.start().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
