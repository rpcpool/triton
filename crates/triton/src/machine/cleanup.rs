//! Machine registry inventory and cleanup. Every destructive operation checks the account snapshot again.

mod graph;
mod registry;

use std::collections::BTreeSet;
use std::io::IsTerminal as _;
use std::time::SystemTime;

use anyhow::{Context as _, ensure};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::api::{Client, Machine, RegistryScope};
use super::imagekey;
use super::push::DEFAULT_REGISTRY;
use super::{confirm, print_json};
use graph::Graph;
use registry::{Pending, Registry};

#[derive(clap::Args)]
pub struct Confirm {
    /// Delete without asking for confirmation. Required without a terminal.
    #[arg(short = 'y', long)]
    yes: bool,
}

impl Confirm {
    fn ask(&self, question: &str) -> anyhow::Result<()> {
        if !self.yes {
            ensure!(
                std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
                "deletion needs a terminal or --yes"
            );
            ensure!(confirm(question)?, "cancelled");
        }
        Ok(())
    }
}

#[derive(clap::Args)]
pub struct Prune {
    /// Also collect unreferenced blobs in every repository with a listed manifest.
    /// Pause uploads first. Repositories with only blobs require a local pending cleanup record.
    #[arg(long)]
    pub all_repositories: bool,
    #[command(flatten)]
    pub confirm: Confirm,
}

#[derive(clap::Args)]
pub struct Remove {
    /// Repository with tag or digest, e.g. team/app:v1 or team/app@sha256:…
    pub name: String,
    #[command(flatten)]
    pub confirm: Confirm,
}

#[derive(clap::Args)]
pub struct RemoveKey {
    /// Image key label, as shown by machine image key ls.
    name: String,
    #[command(flatten)]
    scope: imagekey::ScopeArgs,
    /// Select one key when several share a label.
    #[arg(long)]
    fingerprint: Option<String>,
    /// Select the KBS resource without a fingerprint.
    #[arg(long, conflicts_with = "fingerprint")]
    legacy: bool,
    #[command(flatten)]
    keys: imagekey::ListArgs,
    #[command(flatten)]
    confirm: Confirm,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Image {
    repository: String,
    digest: String,
    // Inventory aliases can arrive on a different page. Only the joined CLI result has tags.
    #[serde(skip_deserializing)]
    tags: Vec<String>,
    size: u64,
    uploaded_at: String,
}

/// The registry accepts stored aliases beyond the stricter OCI tags used for new pushes.
fn validate_alias(tag: &str) -> anyhow::Result<()> {
    let b = tag.as_bytes();
    ensure!(
        (1..=255).contains(&b.len())
            && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || b"._:+=-".contains(c))
            && tag.parse::<triton_machine_image::Digest>().is_err(),
        "invalid registry alias"
    );
    Ok(())
}

impl Image {
    fn path(&self) -> String {
        format!("/v2/{}/manifests/{}", self.repository, self.digest)
    }

    fn matches(&self, name: &str) -> bool {
        let (_, short) = self
            .repository
            .split_once('/')
            .expect("validated repository");
        let (repo, selector) = match name.split_once('@') {
            Some((repo, digest)) => (repo, digest == self.digest),
            None => {
                let leaf = name.rsplit('/').next().unwrap_or(name);
                let Some((_, tag)) = leaf.split_once(':') else {
                    return false;
                };
                (
                    &name[..name.len() - tag.len() - 1],
                    self.tags.iter().any(|t| t == tag),
                )
            }
        };
        if !selector {
            return false;
        }
        match repo.split_once('/') {
            Some((host, path)) if super::apicred::same_host(host, DEFAULT_REGISTRY) => {
                path == self.repository
            }
            Some((first, _)) if super::api::valid_account(first) => repo == self.repository,
            Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => false,
            _ => repo == short,
        }
    }
}

#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    image: &'a Image,
    age_seconds: u64,
    machines: &'a [String],
}

fn rows<'a>(images: &'a [Image], graph: &'a Graph) -> anyhow::Result<Vec<Row<'a>>> {
    let now = SystemTime::now();
    images
        .iter()
        .enumerate()
        .map(|(i, image)| {
            let uploaded = humantime::parse_rfc3339(&image.uploaded_at)?;
            Ok(Row {
                image,
                age_seconds: now.duration_since(uploaded).unwrap_or_default().as_secs(),
                machines: graph.users(i),
            })
        })
        .collect()
}

fn table(rows: &[Row<'_>]) -> String {
    use std::fmt::Write as _;
    if rows.is_empty() {
        return "no images\n".into();
    }
    let mut out = "REPOSITORY  TAGS  DIGEST  AGE  BYTES  MACHINES\n".to_owned();
    for row in rows {
        let image = row.image;
        let tags = if image.tags.is_empty() {
            "-".into()
        } else {
            image.tags.join(",")
        };
        let age = humantime::format_duration(std::time::Duration::from_secs(row.age_seconds));
        writeln!(
            out,
            "{}  {tags}  {}  {age}  {}  {}",
            image.repository,
            image.digest,
            image.size,
            row.machines.join(", ")
        )
        .unwrap();
    }
    out
}

struct Snapshot {
    images: Vec<Image>,
    machines: Vec<Machine>,
    graph: Graph,
}

impl Snapshot {
    async fn load(client: &Client, registry: &Registry) -> anyhow::Result<Self> {
        let images = registry.images().await?;
        let manifests: Vec<_> = stream::iter(images.iter().map(|image| registry.manifest(image)))
            .buffered(8)
            .try_collect()
            .await?;
        // All regions share the registry, so a machine in any of them keeps its image.
        let machines = client.list_all_regions().await.context("list machines")?;
        let graph = Graph::build(
            &registry.owner,
            DEFAULT_REGISTRY,
            &images,
            &manifests,
            &machines,
        )?;
        Ok(Self {
            images,
            machines,
            graph,
        })
    }

    fn plan(&self, name: Option<&str>) -> anyhow::Result<Vec<usize>> {
        self.graph.ensure_complete()?;
        let Some(name) = name else {
            return Ok(self.graph.prune());
        };
        let mut matches = self
            .images
            .iter()
            .enumerate()
            .filter(|(_, img)| img.matches(name));
        let (i, _) = matches.next().context(
            "no matching image in your account; specify repository:tag or repository@sha256:digest",
        )?;
        ensure!(
            matches.next().is_none(),
            "ambiguous image; specify the complete registry reference"
        );
        self.graph.remove(i)?;
        Ok(vec![i])
    }

    async fn recheck(
        &self,
        client: &Client,
        registry: &Registry,
        deleted: &[&Image],
        mut current: Option<&mut Image>,
    ) -> anyhow::Result<()> {
        self.graph.ensure_complete()?;
        let removed: BTreeSet<_> = deleted
            .iter()
            .map(|img| (&img.repository, &img.digest))
            .collect();
        let mut expected = self
            .images
            .iter()
            .filter(|img| !removed.contains(&(&img.repository, &img.digest)));
        let changed = "the image list changed; run the command again";
        for image in registry.images().await? {
            let prior = expected.next().context(changed)?;
            // A paged DELETE can remove some aliases of its target before returning the next cursor.
            if let Some(target) = current.as_deref_mut()
                && prior.repository == target.repository
                && prior.digest == target.digest
            {
                ensure!(
                    image
                        .tags
                        .iter()
                        .all(|tag| target.tags.binary_search(tag).is_ok()),
                    "{changed}"
                );
                target.tags.clone_from(&image.tags);
                ensure!(&image == target, "{changed}");
            } else {
                ensure!(&image == prior, "{changed}");
            }
        }
        ensure!(expected.next().is_none(), "{changed}");
        self.recheck_machines(client).await
    }

    async fn recheck_machines(&self, client: &Client) -> anyhow::Result<()> {
        fn pins(ms: &[Machine]) -> Vec<(&str, &str, &str)> {
            let mut pins: Vec<_> = ms
                .iter()
                .map(|m| (m.owner.as_str(), m.id.as_str(), m.spec.image.as_str()))
                .collect();
            pins.sort_unstable();
            pins
        }
        let machines = client
            .list_all_regions()
            .await
            .context("recheck machines before deleting")?;
        ensure!(
            pins(&machines) == pins(&self.machines),
            "machine image use changed; run the command again"
        );
        Ok(())
    }
}

pub async fn list(client: &Client, json: bool) -> anyhow::Result<()> {
    let owner = client.account().await?;
    let registry = Registry::open(client, &owner, RegistryScope::Pull).await?;
    let snapshot = Snapshot::load(client, &registry).await?;
    for missing in snapshot.graph.missing() {
        eprintln!("warning: {missing}");
    }
    let rows = rows(&snapshot.images, &snapshot.graph)?;
    if json {
        print_json(&rows)?;
    } else {
        print!("{}", table(&rows));
    }
    Ok(())
}

pub async fn remove(
    client: &Client,
    name: Option<String>,
    all_repositories: bool,
    confirm: Confirm,
    json: bool,
) -> anyhow::Result<()> {
    let owner = client.account().await?;
    let registry = Registry::open(client, &owner, RegistryScope::Pull).await?;
    let root = super::config::xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("registry");
    let mut pending = Pending::open(&root, &owner).await?;
    let snapshot = Snapshot::load(client, &registry).await?;
    let plan = snapshot.plan(name.as_deref())?;
    let images: Vec<_> = plan.iter().map(|&i| &snapshot.images[i]).collect();
    let total = images.iter().try_fold(0u64, |sum, image| {
        sum.checked_add(image.size)
            .context("image byte count overflow")
    })?;
    let repositories = pending.plan(
        &images,
        name.is_none(),
        if all_repositories && name.is_none() {
            &snapshot.images
        } else {
            &[]
        },
    );
    if repositories.is_empty() && !all_repositories && name.is_none() {
        eprintln!(
            "To collect orphaned blobs in repositories with listed images, pause uploads and run triton machine image prune --all-repositories."
        );
    }
    if !repositories.is_empty() {
        for image in &images {
            eprintln!(
                "{}@{}  {} bytes  tags: {:?}",
                image.repository, image.digest, image.size, image.tags
            );
        }
        if !images.is_empty() {
            eprintln!("Up to {total} bytes. Shared layers may reduce the space freed.");
        }
        eprintln!(
            "Clean up unreferenced blobs in {repositories:?}. Pause uploads to these repositories first."
        );
        confirm.ask(if images.is_empty() {
            "Collect unreferenced blobs in the listed repositories?"
        } else {
            "Delete these manifests and all their tags, then clean up unreferenced blobs?"
        })?;
        let writer = Registry::open(client, &owner, RegistryScope::Push).await?;
        snapshot
            .execute(
                client,
                &registry,
                &writer,
                &images,
                &mut pending,
                &repositories,
            )
            .await?;
    }
    if json {
        print_json(&json!({"deleted": images, "estimated_bytes": total, "cleaned": repositories}))?;
    } else {
        println!(
            "deleted {} images, cleaned {} repositories",
            images.len(),
            repositories.len()
        );
    }
    Ok(())
}

impl Snapshot {
    async fn execute(
        &self,
        client: &Client,
        registry: &Registry,
        writer: &Registry,
        images: &[&Image],
        pending: &mut Pending,
        repositories: &BTreeSet<String>,
    ) -> anyhow::Result<()> {
        if images.is_empty() {
            self.recheck(client, registry, &[], None).await?;
        }
        for (i, &image) in images.iter().enumerate() {
            let result = async {
                self.recheck(client, registry, &images[..i], None).await?;
                pending
                    .set(&image.repository, true)
                    .context("record pending cleanup before deletion")?;
                let mut current = image.clone();
                writer
                    .delete(image, async || {
                        self.recheck(client, registry, &images[..i], Some(&mut current))
                            .await
                    })
                    .await
            }
            .await;
            result.with_context(|| format!(
                "stopped at {}@{} after {i} completed deletions; rerun triton machine image prune on this computer to retry pending cleanup",
                image.repository, image.digest
            ))?;
        }
        pending
            .record_all(repositories)
            .context("record the selected repositories before cleanup")?;
        for repository in repositories {
            writer.gc(repository).await.with_context(|| format!(
                "deleted {} manifests; cleanup failed for {repository}; rerun triton machine image prune on this computer",
                images.len()
            ))?;
            pending
                .set(repository, false)
                .context("clear the completed cleanup record")?;
        }
        Ok(())
    }
}

pub async fn remove_key(client: &Client, args: RemoveKey, json: bool) -> anyhow::Result<()> {
    let mut session = crate::secret::Session::open(client, &args.keys.trust).await?;
    let registry = Registry::open(client, &session.owner, RegistryScope::Pull).await?;
    let keys = imagekey::Keys::os(imagekey::root()?, args.keys.store.mode()?);
    let _lock = imagekey::begin_transaction(client, &keys, &mut session).await?;
    let name = match args.scope.protect {
        true => args.scope.local_name(&session, &args.name, false).await?,
        false => args.name.clone(),
    };
    let key = imagekey::deletion(
        &keys,
        &session,
        &name,
        args.fingerprint.as_deref(),
        args.legacy,
    )
    .await?;
    let snapshot = Snapshot::load(client, &registry).await?;
    snapshot.graph.remove_key(&key.path())?;
    snapshot
        .graph
        .check_external_keys(&snapshot.machines, &session.owner, &key.path())
        .await?;
    eprintln!(
        "Image key {} in account {}, series {} (KBS: {}, local: {})",
        key.path(),
        session.owner,
        session.series,
        key.remote,
        key.local
    );
    eprintln!(
        "Images in other registries are checked only when a machine in this account uses them."
    );
    args.confirm.ask("Delete this image key?")?;
    session.ticket = imagekey::fresh_ticket(client, &session.series, &session.writer).await?;
    snapshot.recheck(client, &registry, &[], None).await?;
    key.delete(
        &keys,
        &session,
        snapshot.recheck(client, &registry, &[], None),
    )
    .await?;
    if json {
        print_json(
            &json!({"deleted":key.resource,"resource":key.path(),"series":session.series,"local":key.local,"kbs":key.remote}),
        )?;
    } else {
        println!("deleted image key {}", key.path());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
