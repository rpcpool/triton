//! Runs the services (Trustee's AS and KBS, the writer and the front) as children, each under its
//! own identity and inside its Landlock rules, and restarts each with bounded backoff. After
//! repeated failures the caller powers the VM off. tini, PID 1, reaps orphans.

use std::time::Duration;
use triton_kbs_sandbox::console;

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

    /// The command with an empty environment and no stdin. It drops to the identity before exec.
    #[cfg(target_os = "linux")]
    pub fn command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(self.path());
        command
            .args(self.argv.iter().skip(1))
            .env_clear()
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
        self.start_command(self.command())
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
        self.start_command(command)
    }

    fn start_command(
        &self,
        mut command: tokio::process::Command,
    ) -> std::io::Result<tokio::process::Child> {
        use std::os::fd::AsRawFd as _;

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
            return crate::sandbox::spawn(command);
        };
        let attached = link.attach(&mut command)?;
        let child = crate::sandbox::spawn(command)?;
        attached.serve()?;
        Ok(child)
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

/// Runs `service` until the policy gives up, then returns the reason. Its output goes to the
/// console.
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
        let outcome = match service.start() {
            Ok(mut child) => match child.wait().await {
                Ok(status) => format!("exited with {status}"),
                Err(e) => format!("wait failed: {e}"),
            },
            Err(e) => format!("did not start: {e}"),
        };
        match restarts.exited(started.elapsed()) {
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
