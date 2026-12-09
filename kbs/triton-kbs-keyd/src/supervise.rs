//! Runs the services (Trustee's AS and KBS, the writer and the front) as children, each under its
//! own identity, and restarts each with bounded backoff. After repeated failures the caller powers
//! the VM off. tini, PID 1, reaps orphans.

use std::time::Duration;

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
        let user = Some(confine::service_user(path)?);
        Ok(Self {
            argv,
            user,
            #[cfg(target_os = "linux")]
            link: None,
        })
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

    /// Any command under `user`, for the test boot's probes.
    #[cfg(feature = "insecure-test-boot")]
    pub fn with_user(argv: Vec<String>, user: User) -> Self {
        Self {
            argv,
            user: Some(user),
            link: None,
        }
    }

    /// A command that keeps the caller's identity, for unit tests without root.
    #[cfg(test)]
    pub(crate) fn unconfined(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            user: None,
            #[cfg(target_os = "linux")]
            link: None,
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
    /// Starts the command. A linked service gets a new channel, served from its start to its exit.
    pub fn start(&self) -> std::io::Result<tokio::process::Child> {
        let mut command = self.command();
        let Some(link) = &self.link else {
            return command.spawn();
        };
        let attached = link.attach(&mut command)?;
        let child = command.spawn()?;
        attached.serve()?;
        Ok(child)
    }
}

/// The build-time services with their identities. See [`parse_commands`] for the format.
pub fn services(spec: Option<&str>) -> Result<Vec<Service>> {
    parse_commands(spec)?
        .into_iter()
        .map(Service::new)
        .collect()
}

/// Runs `service` until the policy gives up, then returns the reason. Its output goes to the
/// console.
#[cfg(target_os = "linux")]
pub async fn run(service: Service, policy: Policy) -> Error {
    use tokio::time::Instant;

    let path = service.path();
    if let Some(user) = service.user {
        eprintln!(
            "triton-kbs-keyd: {path} runs as {} (uid {})",
            user.name, user.id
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
                eprintln!("triton-kbs-keyd: {path} {outcome}; restart in {delay:?}");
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
}
