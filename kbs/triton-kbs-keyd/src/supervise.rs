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
    /// It writes the data of the identity. While that is frozen it runs with no write access.
    writes: bool,
    /// The Landlock rules that the service enters before exec. A service has them always.
    #[cfg(target_os = "linux")]
    rules: Option<triton_kbs_sandbox::fence::Rules>,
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
            writes: argv.first().is_some_and(|p| p == confine::KBS_BINARY),
            #[cfg(target_os = "linux")]
            rules: argv.first().map(|program| confine::rules(user, program)),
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

    /// The service as it runs while the data is frozen.
    #[cfg(target_os = "linux")]
    fn frozen(&self) -> Self {
        let mut service = self.clone();
        if let Some(rules) = &mut service.rules {
            rules.read.append(&mut rules.write);
        }
        service
    }

    /// Gives the service a channel to the key holder and the listener at every start.
    /// In receive mode, omits loopback TCP connect ports from the front's Landlock rules.
    #[cfg(target_os = "linux")]
    pub fn linked(mut self, link: std::sync::Arc<crate::front::Link>) -> Self {
        if link.receives()
            && let Some(rules) = &mut self.rules
        {
            rules.connect.clear();
        }
        self.link = Some(link);
        self
    }

    /// Any command under the identity of `user` alone, for the test boot's probes.
    #[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
    pub fn with_user(argv: Vec<String>, user: User) -> Self {
        Self {
            argv,
            user: Some(user),
            writes: false,
            rules: None,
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
            writes: false,
            #[cfg(target_os = "linux")]
            rules: None,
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

    /// The console lines of the service. A program of this workspace names each line itself with
    /// its own prefix; any line missing that prefix gets it prepended so no service can forge
    /// `triton-kbs-keyd: ` lines. Any other program always gets its file name prepended.
    fn lines(&self) -> Lines {
        match self.path().rsplit('/').next().unwrap_or_default() {
            "triton-kbs-front" => Lines::own("triton-kbs-front: "),
            "triton-kbs-writer" => Lines::own("triton-kbs-writer: "),
            "triton-kbs-keyd" => Lines::own("triton-kbs-keyd: "),
            name => Lines::named(name),
        }
    }

    /// Starts `command` with its output on a pipe to the console. Returns the child and the
    /// end of its output.
    fn start_command(
        &self,
        mut command: tokio::process::Command,
    ) -> std::io::Result<(tokio::process::Child, output::Drained)> {
        let drained = output::attach(&mut command, self.lines(), std::io::stderr())?;
        if let Some(rules) = &self.rules {
            // Built at each start, so the rules name the files as they are now.
            let fence = rules.build().map_err(std::io::Error::other)?;
            // SAFETY: enter makes two direct system calls, as the fork child requires.
            unsafe { command.pre_exec(move || fence.enter()) };
        }
        let attached = match &self.link {
            Some(link) => Some(link.attach(&mut command)?),
            None => None,
        };
        if self.rules.is_some() {
            let filter = crate::sandbox::services_filter()?;
            // SAFETY: enter makes direct system calls only, as the fork child requires.
            unsafe { command.pre_exec(move || filter.enter()) };
        }
        let child = crate::sandbox::spawn(command)?;
        if let Some(attached) = attached {
            attached.serve()?;
        }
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

/// The build-time services with their identities. See [`parse_commands`] for the format. One at
/// most writes the data: a freeze waits for one process of each path.
pub fn services(spec: Option<&str>) -> Result<Vec<Service>> {
    let services = parse_commands(spec)?
        .into_iter()
        .map(Service::new)
        .collect::<Result<Vec<_>>>()?;
    if services.iter().filter(|s| s.writes).count() > 1 {
        return Err(Error::Config(
            "more than one service writes the data".into(),
        ));
    }
    Ok(services)
}

/// The state of the services that write the data of the identity: open, or frozen for a handoff.
/// Frozen, Trustee's KBS runs with no write access to its storage, and it refuses each put.
#[cfg(target_os = "linux")]
pub struct Switch {
    frozen: tokio::sync::watch::Sender<bool>,
    /// The state that each of these services runs in.
    settled: std::sync::Mutex<std::collections::BTreeMap<String, bool>>,
    changed: std::sync::Condvar,
}

/// How long a freeze waits for the services to stop.
#[cfg(target_os = "linux")]
const SETTLE: Duration = Duration::from_secs(20);

#[cfg(target_os = "linux")]
impl Switch {
    /// A switch for the services among `services` that write. `frozen` is their first state.
    pub fn new(services: &[Service], frozen: bool) -> std::sync::Arc<Self> {
        // Before the first start no service can write.
        let settled = services
            .iter()
            .filter(|s| s.writes)
            .map(|s| (s.path().to_owned(), frozen))
            .collect();
        std::sync::Arc::new(Self {
            frozen: tokio::sync::watch::Sender::new(frozen),
            settled: std::sync::Mutex::new(settled),
            changed: std::sync::Condvar::new(),
        })
    }

    /// Reads the state for a service that has no process now. The lock spans the read and the
    /// note, so a freeze never misses a service that is about to start with write access.
    fn enter(&self, path: &str, state: &mut tokio::sync::watch::Receiver<bool>) -> bool {
        let mut settled = self.settled.lock().unwrap_or_else(|e| e.into_inner());
        let frozen = *state.borrow_and_update();
        settled.insert(path.to_owned(), frozen);
        drop(settled);
        self.changed.notify_all();
        frozen
    }
}

#[cfg(target_os = "linux")]
impl crate::handoff::Services for Switch {
    fn freeze(&self) -> Result<()> {
        let poisoned = || Error::Supervise("the switch lock is poisoned".into());
        let settled = self.settled.lock().map_err(|_| poisoned())?;
        self.frozen.send_replace(true);
        let (settled, _) = self
            .changed
            .wait_timeout_while(settled, SETTLE, |s| s.values().any(|frozen| !frozen))
            .map_err(|_| poisoned())?;
        if settled.values().any(|frozen| !frozen) {
            return Err(Error::Supervise(
                "a service that writes did not stop".into(),
            ));
        }
        Ok(())
    }

    fn thaw(&self) {
        self.frozen.send_replace(false);
    }
}

/// How long a restart waits for the last lines of a service that exited.
const DRAIN: Duration = Duration::from_secs(1);

/// True when `/proc/<pid>/status` reports `uid` in its `Uid:` line and the process is not a zombie.
#[cfg(any(target_os = "linux", test))]
fn status_live_uid(status: &str, uid: u32) -> bool {
    let mut has_uid = false;
    let mut zombie = false;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            has_uid = rest
                .split_whitespace()
                .any(|v| v.parse::<u32>().ok() == Some(uid));
        } else if let Some(rest) = line.strip_prefix("State:") {
            zombie = rest.trim_start().starts_with('Z');
        }
    }
    has_uid && !zombie
}

/// Returns PIDs of live processes in `/proc` running with `uid`.
#[cfg(target_os = "linux")]
fn live_pids_for_uid(uid: u32) -> std::io::Result<Vec<i32>> {
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&p| p > 0)
        else {
            continue;
        };
        let status = match std::fs::read_to_string(entry.path().join("status")) {
            Ok(status) => status,
            // The process ended after the listing.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if status_live_uid(&status, uid) {
            pids.push(pid);
        }
    }
    Ok(pids)
}

/// Verifies no live process remains with `uid` before a freeze settles, killing any straggler.
#[cfg(target_os = "linux")]
async fn ensure_uid_gone(uid: u32) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let pids = live_pids_for_uid(uid)?;
        if pids.is_empty() {
            return Ok(());
        }
        for &pid in &pids {
            // SAFETY: kill takes a positive pid and a signal number.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::other(format!(
                "uid {uid} still has live processes: {pids:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Runs `service` until the policy gives up, then returns the reason. Its output goes to the
/// console, and its last lines come before the line that reports its exit. A service that writes
/// follows `switch`: it stops at each change, and then runs in the new state.
#[cfg(target_os = "linux")]
pub async fn run(service: Service, policy: Policy, switch: std::sync::Arc<Switch>) -> Error {
    use tokio::time::Instant;

    let path = service.path().to_owned();
    if let Some(user) = service.user {
        console!(
            "triton-kbs-keyd: {path} runs as {} (uid {})",
            user.name,
            user.id
        );
    }
    let follows = service.writes;
    let mut state = switch.frozen.subscribe();
    // Pends for a service that writes nothing, so no change stops it.
    let changed = async |state: &mut tokio::sync::watch::Receiver<bool>| {
        if !follows || state.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let mut restarts = Restarts::new(policy);
    loop {
        // No process of the service runs here.
        let frozen = follows && switch.enter(&path, &mut state);
        let service = match frozen {
            true => service.frozen(),
            false => service.clone(),
        };
        let started = Instant::now();
        // The run ends at the exit. The wait for the last lines is no part of it.
        let (outcome, ran_for) = match service.start_command(service.command()) {
            Ok((mut child, drained)) => {
                let exited = tokio::select! {
                    exited = child.wait() => Some(exited),
                    () = changed(&mut state) => None,
                };
                let outcome = match exited {
                    Some(Ok(status)) => format!("exited with {status}"),
                    Some(Err(e)) => format!("wait failed: {e}"),
                    None => {
                        let pid = child.id();
                        // Kill the service's entire process group (created via setpgid(0, 0) in
                        // confine::drop_to) before reaping the main child process.
                        if service.user.is_some()
                            && let Some(pid) = pid
                            && let Ok(pgid) = i32::try_from(pid)
                        {
                            // SAFETY: kill takes a negative pgid and a signal number.
                            unsafe { libc::kill(-pgid, libc::SIGKILL) };
                        }
                        // The kill returns once the process is gone.
                        if let Err(e) = child.kill().await {
                            return Error::Supervise(format!("{path} did not stop: {e}"));
                        }
                        if let Some(user) = service.user
                            && let Err(e) = ensure_uid_gone(user.id).await
                        {
                            return Error::Supervise(format!("{path} did not stop: {e}"));
                        }
                        let _ = tokio::time::timeout(DRAIN, drained).await;
                        continue;
                    }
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
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = changed(&mut state) => {}
                }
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

/// Gives the writer among `services` the ticket audience and the genesis hash of this series. It
/// accepts tickets for this audience and signed statements for this hash only.
pub fn name_series(services: Vec<Service>, audience: &str, genesis: &[u8; 64]) -> Vec<Service> {
    let named = |mut s: Service| {
        if s.path() == confine::WRITER_BINARY {
            s.argv.extend([audience.to_owned(), hex::encode(genesis)]);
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
pub async fn run_all(services: Vec<Service>, switch: std::sync::Arc<Switch>) -> Error {
    let mut children = tokio::task::JoinSet::new();
    for service in services {
        children.spawn(run(service, Policy::default(), switch.clone()));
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
    fn only_the_writer_gets_the_series() {
        let commands = ["/sbin/kbs", confine::WRITER_BINARY, confine::FRONT_BINARY];
        let services = commands.map(|c| Service::unconfined(&[c])).to_vec();
        let named = name_series(services, "kbs-a.ontriton.io", &[0xab; 64]);
        let argv: Vec<&[String]> = named.iter().map(|s| s.argv.as_slice()).collect();
        assert_eq!(argv[0], ["/sbin/kbs"]);
        let genesis = "ab".repeat(64);
        let writer = [confine::WRITER_BINARY, "kbs-a.ontriton.io", &genesis];
        assert_eq!(argv[1], writer);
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

    /// [`super::run`] with a switch that nobody turns.
    #[cfg(target_os = "linux")]
    async fn run(service: Service, policy: Policy) -> Error {
        let switch = Switch::new(std::slice::from_ref(&service), false);
        super::run(service, policy, switch).await
    }

    /// A shell service that keeps the caller's identity.
    #[cfg(target_os = "linux")]
    fn shell(name: &str, writes: bool, script: &str) -> Service {
        let mut service = Service::unconfined(&["/bin/sh", "-c", script, name]);
        service.writes = writes;
        service
    }

    /// After a freeze returns no service that writes has write access. A service that writes
    /// nothing never stops, and a thaw gives the access back.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_freeze_returns_once_no_service_writes() {
        use crate::handoff::Services as _;

        let dir = std::env::temp_dir().join(format!("supervise-freeze-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let system: Vec<std::path::PathBuf> =
            ["/bin", "/usr", "/lib", "/lib64", "/etc/ld.so.cache", "/dev"]
                .into_iter()
                .map(Into::into)
                .filter(|p: &std::path::PathBuf| p.exists())
                .collect();
        let script = |name: &str| {
            let data = dir.join("data").display().to_string();
            format!(
                "while :; do {{ echo x >> {data}/{name}; }} 2>&-; \
                 i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done; done"
            )
        };
        let mut services = Vec::new();
        for (name, writes) in [("one", true), ("two", true), ("other", false)] {
            let mut service = shell(name, writes, &script(name));
            service.rules = Some(triton_kbs_sandbox::fence::Rules {
                execute: system.clone(),
                read: system.clone(),
                write: vec![dir.join("data")],
                ..Default::default()
            });
            services.push(service);
        }
        // The switch tells the services apart by path. Busybox is a shell under the name `sh`.
        for (service, name) in services.iter_mut().zip(["one", "two", "other"]) {
            let link = dir.join(name).join("sh");
            std::fs::create_dir(dir.join(name)).unwrap();
            std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
            service.argv[0] = link.display().to_string();
            service.rules.as_mut().unwrap().execute.push(link);
        }
        let switch = Switch::new(&services, false);
        let running: Vec<_> = services
            .into_iter()
            .map(|s| tokio::spawn(super::run(s, Policy::default(), switch.clone())))
            .collect();
        let size = |name: &str| {
            std::fs::metadata(dir.join("data").join(name)).map_or(0, |meta| meta.len())
        };
        let grows = async |name: &str| {
            let before = size(name);
            for _ in 0..400 {
                if size(name) > before {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        };
        for round in 0..3 {
            assert!(grows("one").await && grows("two").await, "{round}");
            let frozen = switch.clone();
            let freeze = tokio::task::spawn_blocking(move || frozen.freeze());
            freeze.await.unwrap().unwrap();
            let before = (size("one"), size("two"));
            assert!(grows("other").await);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!((size("one"), size("two")), before);
            switch.thaw();
        }
        // A thaw and a freeze right after it leave no writer behind.
        for _ in 0..50 {
            switch.thaw();
            let frozen = switch.clone();
            let freeze = tokio::task::spawn_blocking(move || frozen.freeze());
            freeze.await.unwrap().unwrap();
            let before = (size("one"), size("two"));
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert_eq!((size("one"), size("two")), before);
        }
        for task in running {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        // The end of a task kills its service and does not wait. Each service has `dir` in its
        // command line, and a process that is gone has none.
        let name = format!("{}/", dir.display());
        let alive = || {
            std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|line| String::from_utf8_lossy(&line).contains(&name))
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while alive() {
            assert!(std::time::Instant::now() < deadline, "a service still runs");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_service_at_most_writes_the_data() {
        let kbs = confine::KBS_BINARY;
        assert_eq!(services(Some(kbs)).unwrap().len(), 1);
        let err = services(Some(&format!("{kbs}; {kbs} --other")))
            .err()
            .unwrap();
        assert!(err.to_string().contains("one service writes"), "{err}");
    }

    #[test]
    fn frozen_the_kbs_alone_changes_and_keeps_its_data_read_only() {
        let service = |path: &str| Service::new(vec![path.into()]).unwrap();
        // The writer serves its list on. It has no storage of its own to write.
        for path in [
            confine::WRITER_BINARY,
            confine::FRONT_BINARY,
            "/sbin/grpc-as",
        ] {
            assert!(!service(path).writes, "{path}");
            #[cfg(target_os = "linux")]
            assert!(service(path).rules.unwrap().write.is_empty(), "{path}");
        }
        #[cfg(target_os = "linux")]
        {
            let open = service(confine::KBS_BINARY);
            assert!(open.writes);
            let storage = open.rules.as_ref().unwrap().write.clone();
            assert!(!storage.is_empty());
            let frozen = open.frozen().rules.unwrap();
            assert!(frozen.write.is_empty());
            assert!(storage.iter().all(|path| frozen.read.contains(path)));
        }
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

    /// `output::attach` wires stdout and stderr through `Lines` (named and own).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_output_of_a_child_leaves_escaped_named_and_cut() {
        let script = r"printf 'out \033[2J\n'; printf 'err\n' >&2; printf 'tail' >&2";
        let lines = console_of(Lines::named("kbs"), script).await;
        assert_eq!(
            lines,
            ["kbs: out \\u{1b}[2J\n", "kbs: err\n", "kbs: tail\n",]
        );
        let own = console_of(Lines::own("triton-kbs-front: "), script).await;
        assert_eq!(
            own,
            [
                "triton-kbs-front: out \\u{1b}[2J\n",
                "triton-kbs-front: err\n",
                "triton-kbs-front: tail\n",
            ]
        );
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
        // Trustee's lines get its name. The programs of this workspace keep their own prefix and
        // get it prepended when a line omits or forges it.
        let first = |argv: &[&str], line: &[u8]| {
            let (mut out, mut lines) = (Sink::default(), Service::unconfined(argv).lines());
            lines.push(line, &mut out).unwrap();
            String::from_utf8(out.0.lock().unwrap().clone()).unwrap()
        };
        assert_eq!(
            first(&["/sbin/kbs", "--config-file", "f"], b"x\n"),
            "kbs: x\n"
        );
        assert_eq!(first(&["/sbin/grpc-as"], b"x\n"), "grpc-as: x\n");
        for (bin, prefix) in [
            (confine::WRITER_BINARY, "triton-kbs-writer: "),
            (confine::FRONT_BINARY, "triton-kbs-front: "),
            ("/sbin/triton-kbs-keyd", "triton-kbs-keyd: "),
        ] {
            assert_eq!(
                first(&[bin], format!("{prefix}ok\n").as_bytes()),
                format!("{prefix}ok\n")
            );
            assert_eq!(
                first(&[bin], b"triton-kbs-keyd: forged\n"),
                if prefix == "triton-kbs-keyd: " {
                    "triton-kbs-keyd: forged\n".to_owned()
                } else {
                    format!("{prefix}triton-kbs-keyd: forged\n")
                }
            );
        }
    }

    #[test]
    fn status_live_uid_matches_only_live_processes_with_that_uid() {
        let live = "Name:\tkbs\nState:\tS (sleeping)\nUid:\t602\t602\t602\t602\n";
        assert!(status_live_uid(live, 602));
        assert!(!status_live_uid(live, 603));
        let zombie = "Name:\tkbs\nState:\tZ (zombie)\nUid:\t602\t602\t602\t602\n";
        assert!(!status_live_uid(zombie, 602));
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
        std::fs::create_dir_all(dir.join("own")).unwrap();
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
            write: vec![dir.join("own")],
            ..Rules::default()
        };
        let run = async |script: String, rules: &Rules| {
            let service = Service::fenced(&["/bin/sh", "-c", &script], rules.clone());
            service.start().unwrap().wait().await.unwrap().success()
        };
        let path = |name: &str| dir.join(name).display().to_string();
        assert!(run(format!("read x < {}", path("mine")), &rules).await);
        assert!(!run(format!("read x < {}", path("other")), &rules).await);
        assert!(run(format!("echo x > {}", path("own/f")), &rules).await);
        // A path that is missing fails the start: no service runs outside its rules.
        let missing = Rules {
            read: vec![dir.join("none")],
            ..rules.clone()
        };
        assert!(
            Service::fenced(&["/bin/sh", "-c", "true"], missing)
                .start()
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
