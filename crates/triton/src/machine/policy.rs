//! `triton machine policy`: shows the init-data the scheduler runs a machine with, and diffs it
//! key by key against the init-data genpolicy makes locally for the same spec.

use anyhow::{Context as _, bail};
use serde::Serialize;
use toml::{Table, Value};

use super::api::Client;
use super::initdata::{self, InitData};
use super::registry::{Reference, Resolver};
use super::{approval, genpolicy, inspect, kbs, push, render, store, template};
use crate::key::ring::Ring;

#[derive(clap::Args)]
pub struct Args {
    /// Machine ID, 16 lowercase hex characters.
    id: String,
    /// Fail unless the canonical JSON of the API pod template has this SHA-384.
    #[arg(long, value_name = "SHA384", value_parser = super::accept::parse_hash)]
    accept_pod: Option<String>,
    #[command(flatten)]
    kbs: kbs::KbsArgs,
    #[command(flatten)]
    ssh: super::ssh::SshArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Same,
    Changed,
    OnlyRunning,
    OnlyLocal,
}

/// One init-data key. Keys under `[data]` carry a `data.` prefix.
#[derive(Debug, Clone, Serialize)]
pub struct KeyDiff {
    pub key: String,
    pub status: Status,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diff: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub id: String,
    pub running_host_data: String,
    pub local_host_data: String,
    /// HOST_DATA that `create` stored on this computer, if any.
    pub stored_host_data: Option<String>,
    pub keys: Vec<KeyDiff>,
    pub running_init_data: String,
    /// The SHA-384 of the canonical API pod template used for the local init-data.
    pub pod_template_sha384: String,
}

impl Report {
    pub fn matches(&self) -> bool {
        self.keys.iter().all(|k| k.status == Status::Same)
            && self.running_host_data == self.local_host_data
            && self
                .stored_host_data
                .as_ref()
                .is_none_or(|s| *s == self.running_host_data)
    }
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Report> {
    if !super::api::valid_id(&args.id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    let mut opened = args.kbs.open(client, false).await?;
    let m = client.get(&args.id).await?;
    let encoded = m
        .init_data
        .as_deref()
        .context("the scheduler returned no init-data for this machine")?;
    let running = initdata::check(encoded).context("the machine's init-data")?;
    if running.host_data_hex() != m.init_data_sha256 {
        bail!(
            "the scheduler reports init-data sha256 {}, but its init-data hashes to {}",
            m.init_data_sha256,
            running.host_data_hex()
        );
    }
    // `create` names the owner from the scheduler, so the record's owner rebuilds the same claim.
    let owner = (!m.owner.is_empty()).then_some(m.owner.as_str());
    let ssh = args.ssh.load()?;
    // genpolicy pulls the image. A short pull token serves when Docker has no credential.
    let own = Reference::parse(&m.spec.image)
        .is_ok_and(|r| push::in_registry(&r, push::DEFAULT_REGISTRY));
    let fallback = match own {
        true => kbs::mint_local_pull(client).await.ok(),
        false => None,
    };
    let resolver = Resolver::new()?;
    if let (Some(opened), Some(owner)) = (&mut opened, owner) {
        let pull = fallback.as_ref();
        let keys = inspect::image_keys(&resolver, &m.spec.image, owner, pull).await?;
        let ring = Ring::open()?;
        let found = approval::find_secrets(opened.session.as_ref(), &ring, args.kbs.secrets());
        let (_, secrets) = found.await?;
        opened
            .kbs
            .allow(secrets.iter().map(|(kind, name)| format!("{kind}/{name}")));
        opened.kbs.allow(keys);
        // The customer chose these at the create. The stored HOST_DATA covers them.
        let version = approval::Version::parse(&m.id, owner, running.clone(), false)?;
        opened.kbs.space = version.names_space.then_some(version.space);
        opened.kbs.group = version.group;
    }
    let kbs = opened.as_ref().map(|o| &o.kbs);
    let base = ssh.init_data(kbs::initdata_toml(&m.id, owner, kbs)?)?;
    let others = genpolicy::other_images()?;
    let others: Vec<&str> = others.iter().map(String::as_str).collect();
    let auth = resolver
        .for_genpolicy(&m.spec.image, fallback.as_ref(), &others)
        .await?;
    let (pod, pod_template_sha384) = pod(client, &m, args.accept_pod.as_deref(), &ssh).await?;
    let local = render::init_data(&pod, &base, auth.as_ref()).await?.init;
    let dir = store::dir(&store::root()?, &m.id, m.region.as_deref())?;
    let stored = std::fs::read_to_string(dir.join(store::HOST_DATA))
        .ok()
        .map(|s| s.trim().to_owned());
    Ok(Report {
        pod_template_sha384,
        ..report(&m.id, &running, &local, stored)
    })
}

/// The Pod of `m` and the SHA-384 of the canonical template from the API.
async fn pod(
    client: &Client,
    m: &super::api::Machine,
    pinned: Option<&str>,
    ssh: &super::ssh::Keys,
) -> anyhow::Result<(String, String)> {
    let served = client
        .pod_template(m.spec.scratch_gib)
        .await
        .context("read the pod template")?;
    let template = template::Template::new(&served)?;
    let hash = template.sha384();
    if pinned.is_some_and(|p| p != hash) {
        bail!("the pod template of the API has the SHA-384 {hash}, not the accepted one");
    }
    let values = template::Values {
        id: &m.id,
        owner: &m.owner,
        image: &m.spec.image,
        vcpus: m.spec.vcpus,
        memory_mb: m.spec.memory_mb,
        scratch_gib: m.spec.scratch_gib,
    };
    let pod = ssh.pod(&served, template.fill(&values)?)?;
    let pod = template::with_hostname(&pod, &m.name)?;
    Ok((pod, hash))
}

pub fn report(id: &str, running: &InitData, local: &InitData, stored: Option<String>) -> Report {
    Report {
        id: id.to_owned(),
        running_host_data: running.host_data_hex(),
        local_host_data: local.host_data_hex(),
        stored_host_data: stored,
        keys: compare(&running.toml, &local.toml),
        running_init_data: running.toml.clone(),
        pod_template_sha384: String::new(),
    }
}

/// Compares two init-data documents key by key, to show what differs. HOST_DATA compares bytes.
pub fn compare(running: &str, local: &str) -> Vec<KeyDiff> {
    let (a, b) = (flatten(running), flatten(local));
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .map(|k| {
            let (status, diff) = match (a.get(k), b.get(k)) {
                (Some(x), Some(y)) if x == y => (Status::Same, String::new()),
                (Some(x), Some(y)) => (Status::Changed, line_diff(&text(x), &text(y))),
                (Some(_), None) => (Status::OnlyRunning, String::new()),
                _ => (Status::OnlyLocal, String::new()),
            };
            KeyDiff {
                key: k.clone(),
                status,
                diff,
            }
        })
        .collect()
}

fn flatten(doc: &str) -> std::collections::BTreeMap<String, Value> {
    let mut t: Table = doc.parse().unwrap_or_default();
    let data = match t.remove("data") {
        Some(Value::Table(d)) => d,
        _ => Table::new(),
    };
    t.into_iter()
        .chain(data.into_iter().map(|(k, v)| (format!("data.{k}"), v)))
        .collect()
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// The most changed lines passed to the Myers diff. The scheduler chooses the running text, so
/// skewed inputs (many lines on one side, one on the other) must also be bounded by the sum.
const MAX_DIFF_LINES: usize = 4096;

/// Hard wall-clock deadline for one Myers diff run.
const DIFF_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

/// A line diff: `-` running only, `+` local only. It is the shortest one unless the changed part
/// has more than [`MAX_DIFF_LINES`] lines combined.
pub fn line_diff(running: &str, local: &str) -> String {
    use std::fmt::Write as _;

    let (a, b): (Vec<&str>, Vec<&str>) = (running.lines().collect(), local.lines().collect());
    // The lines that both texts start and end with take no part in the diff.
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[head..], &b[head..]);
    let tail = a.iter().rev().zip(b.iter().rev());
    let tail = tail.take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[..a.len() - tail], &b[..b.len() - tail]);
    let mut out = String::new();
    if a.len().saturating_add(b.len()) > MAX_DIFF_LINES {
        for l in a {
            let _ = writeln!(out, "-{l}");
        }
        for l in b {
            let _ = writeln!(out, "+{l}");
        }
        return out;
    }
    let diff = similar::TextDiff::configure()
        .deadline(std::time::Instant::now() + DIFF_DEADLINE)
        .diff_slices(a, b);
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Delete => {
                let _ = writeln!(out, "-{}", change.value());
            }
            similar::ChangeTag::Insert => {
                let _ = writeln!(out, "+{}", change.value());
            }
            similar::ChangeTag::Equal => {}
        }
    }
    out
}

/// The text form: running init-data first, then one line per key, then the diffs.
pub fn render(r: &Report) -> String {
    let mut out = format!("# init-data of machine {} as the scheduler runs it\n", r.id);
    out.push_str(&r.running_init_data);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&format!("running host-data  {}\n", r.running_host_data));
    out.push_str(&format!("local host-data    {}\n", r.local_host_data));
    match &r.stored_host_data {
        Some(s) => out.push_str(&format!("stored host-data   {s}\n")),
        None => out.push_str("stored host-data   none: this computer did not create the machine\n"),
    }
    out.push_str(&format!("pod template       {}\n", r.pod_template_sha384));
    for k in &r.keys {
        let s = match k.status {
            Status::Same => "same",
            Status::Changed => "CHANGED",
            Status::OnlyRunning => "ONLY RUNNING",
            Status::OnlyLocal => "ONLY LOCAL",
        };
        out.push_str(&format!("{s:<13} {}\n", k.key));
    }
    let same_keys = r.keys.iter().all(|k| k.status == Status::Same);
    if same_keys && r.running_host_data != r.local_host_data {
        out.push_str(
            "every key is the same, but the bytes differ: the running init-data is serialized \
             in another form than the canonical one that this CLI writes\n",
        );
    }
    for k in r.keys.iter().filter(|k| !k.diff.is_empty()) {
        out.push_str(&format!(
            "\n--- {} (running)\n+++ {} (local)\n{}",
            k.key, k.key, k.diff
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::initdata::{check, tests::encode};

    const RUNNING: &str = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\"triton.owner\" = \"acct-1\"\n\"policy.rego\" = '''\npackage agent_policy\ndefault ExecProcessRequest := false\n'''\n";

    #[test]
    fn same_init_data_in_another_key_order_matches() {
        let reordered = "algorithm = \"sha256\"\nversion = \"0.1.0\"\n\n[data]\n\"policy.rego\" = '''\npackage agent_policy\ndefault ExecProcessRequest := false\n'''\n\"triton.owner\" = \"acct-1\"\n";
        assert!(
            compare(RUNNING, reordered)
                .iter()
                .all(|k| k.status == Status::Same)
        );
    }

    #[test]
    fn the_same_keys_in_other_bytes_differ_and_say_why() {
        let reordered = RUNNING.replace(
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n",
            "algorithm = \"sha256\"\nversion = \"0.1.0\"\n",
        );
        let running = check(&encode(RUNNING.as_bytes())).unwrap();
        let local = check(&encode(reordered.as_bytes())).unwrap();
        let r = report("0123456789abcdef", &running, &local, None);
        assert!(!r.matches());
        assert!(render(&r).contains("every key is the same, but the bytes differ"));
        let same = report("0123456789abcdef", &running, &running, None);
        assert!(!render(&same).contains("bytes differ"));
        // A comment keeps the key order and still changes the bytes.
        let commented = check(&encode(format!("# note\n{RUNNING}").as_bytes())).unwrap();
        let text = render(&report("0123456789abcdef", &running, &commented, None));
        assert!(
            text.contains("bytes differ") && !text.contains("key order"),
            "{text}"
        );
    }

    #[test]
    fn changed_policy_shows_a_line_diff() {
        let local = RUNNING
            .replace("ExecProcessRequest := false", "ExecProcessRequest := true")
            .replace(
                "\"triton.owner\" = \"acct-1\"\n",
                "\"triton.machine\" = \"0123456789abcdef\"\n",
            );
        let keys = compare(RUNNING, &local);
        let by = |k: &str| keys.iter().find(|d| d.key == k).unwrap().clone();
        let p = by("data.policy.rego");
        assert_eq!(p.status, Status::Changed);
        assert_eq!(
            p.diff,
            "-default ExecProcessRequest := false\n+default ExecProcessRequest := true\n"
        );
        assert_eq!(by("data.triton.owner").status, Status::OnlyRunning);
        assert_eq!(by("data.triton.machine").status, Status::OnlyLocal);
        assert_eq!(by("version").status, Status::Same);
    }

    #[test]
    fn report_needs_equal_host_data_and_stored_copy() {
        let running = check(&encode(RUNNING.as_bytes())).unwrap();
        let r = report("0123456789abcdef", &running, &running, None);
        assert!(r.matches());
        let stored = Some(running.host_data_hex());
        assert!(report("0123456789abcdef", &running, &running, stored).matches());
        let r = report("0123456789abcdef", &running, &running, Some("00".into()));
        assert!(!r.matches());
        let other = check(&encode(RUNNING.replace("acct-1", "acct-2").as_bytes())).unwrap();
        let r = report("0123456789abcdef", &running, &other, None);
        assert!(!r.matches());
        let text = render(&r);
        assert!(text.contains("CHANGED       data.triton.owner"), "{text}");
        assert!(text.contains("-acct-1\n+acct-2\n"), "{text}");
    }

    /// The init-data a genpolicy stand-in makes from `base` and `policy`, with `[data]` in
    /// sorted or reversed order, through the path that `create` and `policy` share.
    #[cfg(unix)]
    async fn rendered(base: &str, policy: &str, reversed: bool) -> InitData {
        use crate::machine::genpolicy::tests::{doc, run_in_temp, writes};
        let base: Table = base.parse().unwrap();
        let mut data: Vec<(String, String)> = base["data"]
            .as_table()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        data.push(("policy.rego".into(), policy.into()));
        if reversed {
            data.reverse();
        }
        let data: Vec<(&str, &str)> = data.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let dir = tempfile::tempdir().unwrap();
        run_in_temp(&writes(dir.path(), "genpolicy", &doc(&data)), "")
            .await
            .0
    }

    #[cfg(unix)]
    fn base_at(kbs_url: &str) -> String {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let kbs = kbs::Kbs::new(kbs_url, cert.into(), true).unwrap();
        let owner = crate::test_support::TEST_OWNER;
        kbs::initdata_toml("0123456789abcdef", Some(owner), Some(&kbs)).unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_then_policy_gives_the_same_host_data() {
        let policy = "package agent_policy\nimage := \"registry.ontriton.io/a/b@sha256:00\"\n";
        let base = base_at("https://kbs-a.ontriton.io");
        // genpolicy writes `[data]` in another order on each run.
        let created = rendered(&base, policy, false).await;
        let local = rendered(&base, policy, true).await;
        let stored = Some(created.host_data_hex());
        let r = report("0123456789abcdef", &created, &local, stored);
        assert_eq!(r.running_host_data, r.local_host_data);
        assert!(r.matches(), "{}", render(&r));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_changed_image_policy_or_kbs_still_differs() {
        let policy = "package agent_policy\nimage := \"registry.ontriton.io/a/b@sha256:00\"\n";
        let base = base_at("https://kbs-a.ontriton.io");
        let created = rendered(&base, policy, false).await;
        let stored = Some(created.host_data_hex());
        let image = policy.replace("sha256:00", "sha256:11");
        let rule = format!("{policy}default ExecProcessRequest := true\n");
        let cases = [
            (rendered(&base, &image, true).await, "data.policy.rego"),
            (rendered(&base, &rule, true).await, "data.policy.rego"),
            (
                rendered(&base_at("https://kbs-b.ontriton.io"), policy, true).await,
                "data.aa.toml",
            ),
        ];
        for (local, key) in cases {
            let r = report("0123456789abcdef", &created, &local, stored.clone());
            assert_ne!(r.running_host_data, r.local_host_data);
            assert!(!r.matches());
            let changed = r.keys.iter().find(|k| k.key == key).unwrap();
            assert_eq!(changed.status, Status::Changed);
        }
    }

    #[tokio::test]
    async fn pod_accepts_a_matching_pin_and_uses_the_machine_record() {
        use crate::machine::api::mock;

        let (client, _) = mock::serve_machine("registry.ontriton.io", None).await;
        let machine = super::super::api::Machine {
            id: mock::MACHINE.into(),
            name: "web".into(),
            owner: "machine-owner".into(),
            spec: super::super::api::Spec {
                image: "registry.ontriton.io/team/image@sha256:0123".into(),
                vcpus: 7,
                memory_mb: 6144,
                scratch_gib: 0,
            },
            status: "stopped".into(),
            reason: None,
            created_at: String::new(),
            init_data_sha256: String::new(),
            init_data: None,
            region: None,
        };
        let served_hash = template::Template::new(&template::tests::served())
            .unwrap()
            .sha384();

        let (filled, hash) = pod(&client, &machine, Some(&served_hash), &Default::default())
            .await
            .unwrap();
        assert_eq!(hash, served_hash);
        let filled: serde_json::Value = serde_json::from_str(&filled).unwrap();
        assert_eq!(
            filled["metadata"]["labels"]["example/owner"],
            "machine-owner"
        );
        assert_eq!(filled["spec"]["hostname"], "web");
        let container = &filled["spec"]["containers"][0];
        assert_eq!(container["image"], machine.spec.image);
        assert_eq!(container["resources"]["limits"]["cpu"], "7");
        assert_eq!(container["resources"]["limits"]["memory"], "6144Mi");
        assert_eq!(container["resources"]["requests"]["cpu"], "7");
        assert_eq!(container["resources"]["requests"]["memory"], "6144Mi");

        let other = "0".repeat(96);
        let err = pod(&client, &machine, Some(&other), &Default::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not the accepted one"), "{err}");
    }

    #[test]
    fn line_diff_keeps_common_lines_out() {
        assert_eq!(line_diff("a\nb\nc\n", "a\nc\nd\n"), "-b\n+d\n");
        assert_eq!(line_diff("", "x"), "+x\n");
        assert_eq!(line_diff("x\ny", "x\ny"), "");
        assert_eq!(line_diff("a\nb\nc", "a\nx\nc"), "-b\n+x\n");
        assert_eq!(line_diff("a\na\na", "a\na"), "-a\n");
        assert!(matches!(
            line_diff("a\nb", "b\na").as_str(),
            "-a\n+a\n" | "+b\n-b\n"
        ));
    }

    #[test]
    fn a_large_diff_takes_bounded_memory() {
        let lines = |n: usize, prefix: &str| -> String {
            (0..n).map(|i| format!("{prefix}{i}\n")).collect()
        };
        // Equal texts of any size, and a small change inside a large text, keep the short diff.
        let big = lines(5_000, "l");
        assert_eq!(line_diff(&big, &big), "");
        let changed = format!("{big}new\n{big}");
        assert_eq!(line_diff(&format!("{big}{big}"), &changed), "+new\n");
        // 3000 common lines between changed ends are more than the table may hold.
        let common = lines(3000, "l");
        let (running, local) = (format!("s\n{common}e\n"), format!("S\nnew\n{common}E\n"));
        let want = format!(
            "-s\n{}-e\n+S\n+new\n{}+E\n",
            lines(3000, "-l"),
            lines(3000, "+l")
        );
        assert_eq!(line_diff(&running, &local), want);
        // Texts past the cap with no common line fall back immediately.
        let (a, b) = (lines(5_000, "a"), lines(5_000, "b"));
        assert_eq!(line_diff(&a, &b).lines().count(), 10_000);
    }

    #[test]
    fn skewed_diff_hits_fallback_immediately() {
        let many: String = (0..5_000).map(|i| format!("running-{i}\n")).collect();
        let one = "local-0\n";
        let start = std::time::Instant::now();
        let diff = line_diff(&many, one);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(50),
            "skewed diff took {elapsed:?}"
        );
        assert_eq!(diff.lines().count(), 5_001);
        assert!(diff.starts_with("-running-0\n"));
        assert!(diff.ends_with("+local-0\n"));
    }
}
