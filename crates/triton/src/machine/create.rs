//! `triton machine create`: pins the image, fills the Pod template of the API, has the
//! customer accept the Pod, runs genpolicy locally and sends the init-data to the scheduler.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};

use super::accept::{self, Terminal};
use super::api::{Client, CreateRequest, Machine, Spec};
use super::apicred::ApiCredential;
use super::approval::{Take, Version};
use super::initdata::InitData;
use super::registry::{Reference, Resolver};
use super::{api, approval, genpolicy, inspect, kbs, names, push, render, store, template};
use crate::kbs::write::Kind;
use crate::key::group::{Desk, Group, Groups, needed};
use crate::key::ring::Ring;
use crate::secret::Session;

/// How many generated names a create tries before it fails.
const NAME_TRIES: usize = 5;
/// The pauses between the tries of a create without a clear answer.
#[cfg(not(test))]
const CREATE_PAUSES: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];
#[cfg(test)]
const CREATE_PAUSES: [Duration; 3] = [Duration::from_millis(5); 3];

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    input: Input,
    /// Hostname of the machine. Your other machines reach it by this name. Without it the CLI
    /// generates a name such as `otter-jumps-42`.
    #[arg(long, value_parser = api::parse_name)]
    name: Option<String>,
    /// Accept the pod without a prompt when the canonical JSON of the API template has this
    /// SHA-384. `triton machine plan` prints it.
    #[arg(long, value_name = "SHA384", value_parser = accept::parse_hash)]
    accept_pod: Option<String>,
    /// Make a new version of this machine in the same region: stop it, and hand the secrets that it
    /// stored to the new machine with one signature. The old machine can then no longer read them.
    #[arg(long, value_name = "ID")]
    replace: Option<String>,
    #[command(flatten)]
    kbs: kbs::KbsArgs,
}

#[derive(clap::Args)]
pub struct Input {
    /// Image to run. A tag is resolved to its sha256 digest first. A create that needs a signature
    /// with your key takes an image with its digest only.
    #[arg(long)]
    image: String,
    /// vCPU count.
    #[arg(long, default_value_t = 1)]
    vcpus: u32,
    /// Memory in MiB.
    #[arg(long, default_value_t = 1024)]
    memory_mb: u32,
    /// Encrypted /scratch request in GiB (0 disables it, maximum 16). Data is lost on stop.
    /// Exceeding the requested size can cause eviction.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=16))]
    scratch_gib: u32,
    #[command(flatten)]
    ssh: super::ssh::SshArgs,
}

#[derive(serde::Serialize)]
pub struct Plan {
    pub image: String,
    pub template_sha384: String,
    pub preview_id: &'static str,
    pub pod: serde_json::Value,
}

/// What create made, for the output.
pub struct Created {
    pub machine: Machine,
    pub host_data: String,
    pub dir: PathBuf,
}

/// The pull credential for this computer and genpolicy, for an image in the Triton registry.
/// It is short-lived: genpolicy sends it with its own registry client.
async fn local_pull(
    client: &Client,
    wanted: bool,
    origin: &reqwest::Url,
) -> anyhow::Result<Option<ApiCredential>> {
    if !wanted {
        return Ok(None);
    }
    Ok(Some(kbs::mint_local_pull_at(client, origin).await?))
}

/// The registries for a machine.
pub(super) struct Site {
    /// The machine registry, where an image must be under the owner's prefix.
    pub(super) registry: String,
    /// The origin of the registry that the API issues pull tokens for.
    pub(super) tokens: reqwest::Url,
    /// The folder with the files of each machine.
    pub(super) machines: PathBuf,
}

impl Site {
    fn configured() -> anyhow::Result<Self> {
        let registry = std::env::var("TRITON_REGISTRY")
            .ok()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| push::DEFAULT_REGISTRY.to_owned());
        Ok(Self {
            registry,
            tokens: kbs::default_registry_origin()?,
            machines: store::root()?,
        })
    }

    async fn owner(&self, client: &Client, image: &str) -> anyhow::Result<String> {
        let owner = client.account().await.context("look up your account")?;
        push::check_owner_image(image, &owner, &self.registry)?;
        Ok(owner)
    }

    async fn pull(&self, client: &Client, image: &str) -> anyhow::Result<Option<ApiCredential>> {
        let tokens = super::apicred::authority(&self.tokens).context("the registry has no host")?;
        let own = Reference::parse(image).is_ok_and(|r| push::in_registry(&r, &tokens));
        local_pull(client, own, &self.tokens).await
    }
}

struct PreparedPod {
    ssh: super::ssh::Keys,
    spec: Spec,
    pod: String,
    template_sha384: String,
}

async fn prepare_pod(
    client: &Client,
    input: &Input,
    id: &str,
    owner: &str,
    resolver: &Resolver,
    pull: Option<&ApiCredential>,
) -> anyhow::Result<PreparedPod> {
    let ssh = input.ssh.load()?;
    let (image, _) = resolver
        .resolve(&input.image, pull)
        .await
        .context("resolve the image digest")?;
    let served = client
        .pod_template(input.scratch_gib)
        .await
        .context("read the pod template")?;
    let spec = Spec {
        image,
        vcpus: input.vcpus,
        memory_mb: input.memory_mb,
        scratch_gib: input.scratch_gib,
    };
    let values = template::Values {
        id,
        owner,
        image: &spec.image,
        vcpus: spec.vcpus,
        memory_mb: spec.memory_mb,
        scratch_gib: spec.scratch_gib,
    };
    let template = template::Template::new(&served)?;
    Ok(PreparedPod {
        pod: ssh.pod(&served, template.fill(&values)?)?,
        ssh,
        template_sha384: template.sha384(),
        spec,
    })
}

pub async fn plan(client: &Client, input: Input) -> anyhow::Result<Plan> {
    plan_in(client, input, &Site::configured()?).await
}

async fn plan_in(client: &Client, input: Input, site: &Site) -> anyhow::Result<Plan> {
    const PREVIEW_ID: &str = "0000000000000000";
    let owner = site.owner(client, &input.image).await?;
    let reference = Reference::parse(&input.image).context("resolve the image digest")?;
    let pull = if reference.digest.is_none() {
        site.pull(client, &input.image).await?
    } else {
        None
    };
    let resolver = Resolver::new()?;
    let prepared =
        prepare_pod(client, &input, PREVIEW_ID, &owner, &resolver, pull.as_ref()).await?;
    Ok(Plan {
        image: prepared.spec.image,
        template_sha384: prepared.template_sha384,
        preview_id: PREVIEW_ID,
        pod: serde_json::from_str(&prepared.pod)?,
    })
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Created> {
    let mut desk = Desk::open()?;
    run_at(
        client,
        args,
        &mut accept::Console,
        &render::Genpolicy,
        &mut desk,
    )
    .await
}

async fn run_at(
    client: &Client,
    args: Args,
    term: &mut dyn Terminal,
    genpolicy: &impl render::Render,
    desk: &mut Desk,
) -> anyhow::Result<Created> {
    let site = Site::configured()?;
    let opened = args.kbs.open(client, args.replace.is_some()).await?;
    run_in(client, args, term, genpolicy, &site, Some(opened), desk).await
}

/// `run_at` for the registries and the folder of `site` and for an open KBS. Only tests open none.
pub(super) async fn run_in(
    client: &Client,
    args: Args,
    term: &mut dyn Terminal,
    genpolicy: &impl render::Render,
    site: &Site,
    opened: Option<kbs::Opened>,
    desk: &mut Desk,
) -> anyhow::Result<Created> {
    let region = client.create_region().await?;
    let (mut kbs, mut session) = match opened {
        Some(o) => (Some(o.kbs), o.session),
        None => (None, None),
    };
    // The init-data names the owner, and the KBS releases secrets only to that owner.
    let owner = site.owner(client, &args.input.image).await?;
    let id = template::new_id()?;
    let pull = site.pull(client, &args.input.image).await?;
    let resolver = Resolver::new()?;
    // The scheduler renders the Pod from its template, so the customer accepts that Pod first.
    let PreparedPod {
        ssh,
        spec,
        pod,
        template_sha384,
    } = prepare_pod(client, &args.input, &id, &owner, &resolver, pull.as_ref()).await?;
    let mut signing = Signing::default();
    if let Some(kbs) = &mut kbs {
        let keys = inspect::image_keys(&resolver, &spec.image, &owner, pull.as_ref()).await?;
        let s = session.as_ref();
        let secrets = args.kbs.secrets();
        signing = Signing::plan(kbs, s, &desk.ring, secrets, keys).await?;
        if let (Some(old), Some(s)) = (&args.replace, s) {
            signing
                .replace(client, kbs, s, &site.machines, &desk.ring, old)
                .await?;
        }
    }
    let signed = signing.take.is_some() || !signing.needs.is_empty();
    signing.warn(&desk.ring);
    if signed {
        check_pinned(&args.input.image)?;
        let old = signing.take.as_ref().map(|t| &t.group);
        desk.ready(signing.needs.iter().chain(old))?;
    }
    let mut name = match &args.name {
        Some(name) => name.clone(),
        None => names::generate()?,
    };
    if signed {
        // A signature covers the name, so a taken one must show before the touch.
        name = free_name(client, name, args.name.is_none(), args.replace.as_deref()).await?;
    }
    let mut pod = template::with_hostname(&pod, &name)?;
    let review = accept::Review {
        pod: &pod,
        template_sha384: &template_sha384,
    };
    accept::decide(&review, args.accept_pod.as_deref(), term)?;
    // genpolicy pulls the image too, so it gets the short credential when Docker has none.
    let others = genpolicy::other_images()?;
    let others: Vec<&str> = others.iter().map(String::as_str).collect();
    let auth = resolver
        .for_genpolicy(&spec.image, pull.as_ref(), &others)
        .await?;
    let done = |init: InitData, dir: PathBuf, machine: Machine, name: &str| {
        let host_data = init.host_data_hex();
        check_answer(&machine, &id, name, &host_data, &owner)?;
        check_region(&machine, region)?;
        if machine.spec.scratch_gib != spec.scratch_gib {
            bail!("the API returned a different scratch size for machine {id}");
        }
        Ok(Created {
            machine,
            host_data,
            dir,
        })
    };
    let dir = store::dir(&site.machines, &id, Some(region))?;
    if let Some(s) = &mut session {
        signing.start_groups(client, s).await?;
    }
    if signed {
        let (kbs, session) = (kbs.as_mut(), session.as_mut());
        let (kbs, session) = kbs.zip(session).context("no KBS session")?;
        let stopped = signing.stop_old(client).await?;
        let prepared = async {
            signing.take_space(client, kbs, session).await?;
            let base = ssh.init_data(kbs::initdata_toml(&id, Some(&owner), Some(kbs))?)?;
            let rendered = genpolicy.init_data(&pod, &base, auth.as_ref()).await?;
            store::save(&dir, &rendered.init, &rendered.pod_yaml)?;
            eprintln!("machine {name} ({id}) runs {}", spec.image);
            signing
                .approve(client, session, desk, &id, &rendered.init)
                .await?;
            anyhow::Ok(rendered.init)
        }
        .await;
        let init = prepared.map_err(|e| {
            let unknown = format!(
                "run `triton machine create --replace {id}` with the same region, image and \
                 secrets. It goes on when machine {id} holds the secrets, and says who holds them \
                 when not"
            );
            approval::next_step(e, stopped.as_deref(), unknown)
        })?;
        let request = CreateRequest {
            id: &id,
            name: &name,
            spec: &spec,
            init_data: &init.encoded,
            region,
        };
        let machine = match create_signed(client, &request, &init.host_data_hex()).await {
            Ok(machine) => machine,
            Err(failed) => {
                let old = signing.take.as_ref().map(|t| t.old.id.as_str());
                return Err(failed.explain(client, session, &id, &init, old).await);
            }
        };
        return done(init, dir, machine, &name).map_err(|e| match &signing.take {
            Some(take) => e.context(format!(
                "machine {id} holds the secrets of machine {} now, and its deletion deletes them",
                take.old.id
            )),
            None => e,
        });
    }
    let base = ssh.init_data(kbs::initdata_toml(&id, Some(&owner), kbs.as_ref())?)?;
    let mut tries = if args.name.is_none() { NAME_TRIES } else { 1 };
    let (init, created) = loop {
        // The Pod that genpolicy pins is the accepted one. Only another generated name changes it.
        let rendered = genpolicy.init_data(&pod, &base, auth.as_ref()).await?;
        let render::Rendered { init, pod_yaml } = rendered;
        store::save(&dir, &init, &pod_yaml)?;
        let request = CreateRequest {
            id: &id,
            name: &name,
            spec: &spec,
            init_data: &init.encoded,
            region,
        };
        let created = client.create(&request).await;
        tries -= 1;
        if tries == 0 || !created.as_ref().is_err_and(api::wants_another_name) {
            break (init, created);
        }
        store::discard(&dir)?;
        name = names::generate()?;
        pod = template::with_hostname(&pod, &name)?;
    };
    let machine = created.with_context(|| {
        format!(
            "create machine {id} (local files kept in {})",
            dir.display()
        )
    })?;
    done(init, dir, machine, &name)
}

/// What the customer signs for the new machine.
#[derive(Default)]
struct Signing {
    /// The groups of the protected secrets and image keys.
    needs: Vec<Group>,
    /// The group in the init-data.
    named: Option<Group>,
    /// The handover of `--replace`.
    take: Option<Take>,
}

impl Signing {
    /// Puts the secrets, the image keys and the key group in the init-data settings `kbs`, and
    /// says what Triton can read.
    async fn plan(
        kbs: &mut kbs::Kbs,
        s: Option<&Session>,
        ring: &Ring,
        secrets: &[String],
        image_keys: Vec<String>,
    ) -> anyhow::Result<Self> {
        let (groups, secrets) = approval::find_secrets(s, ring, secrets).await?;
        for (kind, name) in &secrets {
            match kind.group() {
                Some(group) => eprintln!("secret {name}: protected by key group {group}"),
                None => eprintln!("secret {name}: not protected: Triton can read it"),
            }
        }
        let image_kinds = image_keys
            .iter()
            .filter_map(|k| k.split_once('/')?.0.parse().ok());
        let image_kinds: Vec<Kind> = image_kinds.collect();
        let secret_groups = needed(secrets.iter().map(|(kind, _)| kind));
        if !secret_groups.is_empty() && image_kinds.contains(&Kind::ImageKey) {
            eprintln!(
                "note: Triton can read the key of this image. Push it with `triton machine image \
                 push --protect` to protect it too"
            );
        }
        let needs = needed(secrets.iter().map(|(kind, _)| kind).chain(&image_kinds));
        let needs = needs.iter().map(|g| groups.get(g));
        let needs: Vec<Group> = needs.collect::<anyhow::Result<_>>()?;
        let mut named = None;
        if s.is_some() {
            let group = needs.first().cloned().or_else(|| groups.usual(ring));
            if group.is_none() {
                eprintln!(
                    "note: this machine has no key group, so the secrets that it stores itself \
                     can never move to a new version. Make a key first with `triton key add`"
                );
            }
            kbs.group = group.as_ref().map(|g| g.id.clone());
            named = group;
        }
        kbs.allow(secrets.iter().map(|(kind, name)| format!("{kind}/{name}")));
        kbs.allow(image_keys);
        Ok(Self {
            needs,
            named,
            take: None,
        })
    }

    /// Warns about a group with one key, and about keys that cannot sign for the machine.
    fn warn(&self, ring: &Ring) {
        let named = self.named.iter();
        let named = named.filter(|n| self.needs.iter().all(|g| g.id != n.id));
        for group in self.needs.iter().chain(named) {
            group.warn_single();
        }
        if let (Some(group), None, []) = (&self.named, &self.take, &self.needs[..]) {
            let outside = ring.entries.iter().filter(|e| !group.keys.contains(&e.key));
            let outside: Vec<_> = outside.map(|e| e.name.as_str()).collect();
            if !outside.is_empty() {
                eprintln!(
                    "note: this machine uses key group {}. These keys are not in it and cannot \
                     hand its secrets over: {}. Add them with `triton key group add`",
                    group.id,
                    outside.join(", ")
                );
            }
        }
    }

    /// Stores the first member record of each new group before any machine names it. The account
    /// has a limit for groups, and a group without a record cannot hand secrets over.
    async fn start_groups(&self, client: &Client, s: &mut Session) -> anyhow::Result<()> {
        let groups = self.needs.iter().chain(&self.named);
        let new: Vec<&Group> = groups.filter(|g| !g.started).collect();
        if new.is_empty() {
            return Ok(());
        }
        s.renew(client).await?;
        for group in new {
            group.start(s).await?;
        }
        Ok(())
    }

    /// Plans the handover from the machine `old`. Nothing changes yet.
    async fn replace(
        &mut self,
        client: &Client,
        kbs: &mut kbs::Kbs,
        s: &Session,
        root: &Path,
        ring: &Ring,
        old: &str,
    ) -> anyhow::Result<()> {
        let version = Version::load(root, client, old, &s.owner).await?;
        let version = version.with_context(|| format!("machine {old} has no init-data"))?;
        let groups = Groups::read(s, ring).await?;
        let take = Take::plan(s, root, &groups, version).await?;
        kbs.group = Some(take.group.id.clone());
        self.named = Some(take.group.clone());
        self.take = Some(take);
        Ok(())
    }

    /// Stops the old machine. See [`Take::stop_old`].
    async fn stop_old(&self, client: &Client) -> anyhow::Result<Option<String>> {
        let Some(take) = &self.take else {
            return Ok(None);
        };
        take.stop_old(client).await
    }

    /// Names the space of the stopped machine in the init-data, when it holds anything.
    async fn take_space(
        &mut self,
        client: &Client,
        kbs: &mut kbs::Kbs,
        s: &mut Session,
    ) -> anyhow::Result<()> {
        let Some(take) = &self.take else {
            return Ok(());
        };
        s.renew(client).await?;
        if take.has_secrets(s).await? {
            kbs.space = Some(take.old.space.clone());
        } else {
            eprintln!(
                "machine {} stored no secrets, so there is nothing to hand over",
                take.old.id
            );
            self.take = None;
        }
        Ok(())
    }

    async fn approve(
        &self,
        client: &Client,
        s: &mut Session,
        desk: &mut Desk,
        id: &str,
        init: &InitData,
    ) -> anyhow::Result<()> {
        if self.needs.is_empty() && self.take.is_none() {
            return Ok(());
        }
        let take = self.take.as_ref();
        let approved = approval::approve(client, s, desk, id, init, &self.needs, take).await;
        if let Err(e) = &approved {
            approval::offer_withdrawal(s, desk, e, &init.host_data_hex(), &[]).await;
        }
        approved
    }
}

/// Refuses an image without a digest. The signature approves one exact image, and the registry
/// chooses the image behind a tag.
fn check_pinned(image: &str) -> anyhow::Result<()> {
    if Reference::parse(image)?.digest.is_none() {
        bail!(
            "this create needs a signature with your key, so --image needs the digest: {image:?} \
             has none, and the registry would choose the image that you approve. Use \
             <image>@sha256:<digest>, as `triton machine image push` prints it"
        );
    }
    Ok(())
}

/// A name that no machine of the account has. Another one is generated only for a generated one.
/// `old` is the machine that hands its secrets over.
async fn free_name(
    client: &Client,
    name: String,
    generated: bool,
    old: Option<&str>,
) -> anyhow::Result<String> {
    let machines = client.list().await.context("check the machine name")?;
    let free = |name: &str| machines.iter().all(|m| m.name != name);
    if free(&name) {
        return Ok(name);
    }
    for _ in 0..NAME_TRIES {
        if !generated {
            break;
        }
        let other = names::generate()?;
        if free(&other) {
            return Ok(other);
        }
    }
    if let Some(old) = old
        && machines.iter().any(|m| m.name == name && m.id == old)
    {
        bail!(
            "machine {old} has the name {name}, so the new version needs another --name. Keep \
             machine {old} until the handover is done: its deletion deletes the secrets to hand over"
        );
    }
    bail!("the name {name} is taken; use another --name, or delete the machine that has it")
}

/// A create of an approved machine that did not work.
struct Failed {
    error: anyhow::Error,
    /// The API has no such machine.
    clear: bool,
}

/// Sends the create of an approved machine until the answer is clear. The request never changes,
/// because the signature covers it.
async fn create_signed(
    client: &Client,
    request: &CreateRequest<'_>,
    host_data: &str,
) -> Result<Machine, Failed> {
    let mut pauses = CREATE_PAUSES.iter();
    // Set once the API may still act on an earlier request. A later refusal never clears it.
    let mut unsure = false;
    loop {
        let error = match client.create(request).await {
            Ok(machine) => return Ok(machine),
            Err(e) => e,
        };
        let absent = match client.get(request.id).await {
            Ok(m) if m.init_data_sha256 == host_data => return Ok(m),
            Ok(_) => true,
            Err(e) => api::not_found(&e),
        };
        if api::clearly_refused(&error) {
            let clear = absent && !unsure;
            return Err(Failed { error, clear });
        }
        unsure = true;
        match pauses.next() {
            Some(pause) => tokio::time::sleep(*pause).await,
            None => {
                let clear = false;
                return Err(Failed { error, clear });
            }
        }
    }
}

impl Failed {
    /// Says how to go on. Without a handover, it withdraws the approval of a refused machine.
    async fn explain(
        self,
        client: &Client,
        s: &mut Session,
        id: &str,
        init: &InitData,
        old: Option<&str>,
    ) -> anyhow::Error {
        let Self { error, clear } = self;
        if !clear {
            return error.context(format!(
                "the API did not say if it made machine {id}, which is approved. Check with \
                 `triton machine get {id}`"
            ));
        }
        if let Some(old) = old {
            return error.context(format!(
                "the API refused machine {id}, which holds the secrets of machine {old} now. Keep \
                 its local files and run `triton machine create --replace {id}` with the same \
                 region, image and secrets"
            ));
        }
        let withdrawn = async {
            s.renew(client).await?;
            approval::withdraw(s, &init.host_data_hex()).await
        };
        match withdrawn.await {
            Ok(_) => error.context(format!("create machine {id}; its approval is withdrawn")),
            Err(e) => error.context(format!(
                "create machine {id}; its approval stays ({e:#}). Remove it with `triton machine \
                 approval rm {}`",
                init.host_data_hex()
            )),
        }
    }
}

/// Checks that the machine of the answer is in the region that this create asked for.
fn check_region(machine: &Machine, region: &str) -> anyhow::Result<()> {
    let id = &machine.id;
    match machine.region.as_deref() {
        Some(got) if got == region => Ok(()),
        Some(got) => bail!(
            "the API made machine {id} in region {got}, not {region}; \
             delete it with triton machine delete {id} --region {got}"
        ),
        None => bail!(
            "the API made machine {id} but did not confirm the region {region}; \
             remove the default region (TRITON_REGION and region in the config file), \
             then delete it with triton machine delete {id}"
        ),
    }
}

/// Checks that the machine of the answer is the one that this create asked for.
fn check_answer(
    machine: &Machine,
    id: &str,
    name: &str,
    host_data: &str,
    owner: &str,
) -> anyhow::Result<()> {
    if machine.id != id || machine.init_data_sha256 != host_data {
        bail!(
            "the scheduler answered machine {} with init-data sha256 {}, want {id} and {host_data}",
            machine.id,
            machine.init_data_sha256
        );
    }
    if machine.owner != owner {
        bail!(
            "the scheduler made machine {id} for owner {}, but its init-data names {owner}; delete it",
            machine.owner
        );
    }
    if machine.name != name {
        bail!(
            "the scheduler made machine {id} with the name {:?}, want {name:?}; delete it",
            machine.name
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::machine::accept::tests::Script;
    use crate::machine::api::mock;

    /// A stand-in for genpolicy that returns the Pod as the policy.
    pub(in crate::machine) struct Fixed;

    fn desk() -> Desk {
        Desk::software(&[])
    }

    impl render::Render for Fixed {
        async fn init_data(
            &self,
            pod: &str,
            base: &str,
            _: Option<&crate::machine::registry::GenpolicyAuth<'_>>,
        ) -> anyhow::Result<render::Rendered> {
            let mut doc: toml::Table = base.parse()?;
            doc["data"]
                .as_table_mut()
                .context("no data")?
                .insert("policy.rego".into(), pod.into());
            let encoded = crate::machine::initdata::encode(&toml::to_string(&doc)?);
            Ok(render::Rendered {
                init: crate::machine::initdata::check(&encoded)?,
                pod_yaml: pod.to_owned(),
            })
        }
    }

    /// Runs a whole create and returns each body that the API got. `answer` maps the request number
    /// and name to the name in the answer, or to the `id_reusable` of a `name_taken` refusal.
    async fn create_answered(
        flags: &[&str],
        answer: fn(usize, &str) -> Result<Option<String>, bool>,
    ) -> (anyhow::Result<Created>, Vec<serde_json::Value>) {
        create_with(flags, answer, None, AMS).await
    }

    /// The chosen region, the ones that the API lists, and the one in its answer.
    struct Regions {
        chosen: Option<&'static str>,
        listed: &'static [&'static str],
        answered: Option<&'static str>,
    }

    const AMS: Regions = Regions {
        chosen: Some("ams"),
        listed: &["ams"],
        answered: Some("ams"),
    };

    fn parse_args(image: &str, flags: &[&str]) -> Args {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let base = ["t", "--image", image];
        Cli::try_parse_from([&base[..], flags].concat())
            .unwrap()
            .args
    }

    /// Like [`create_answered`], for an API that answers with `scratch` and `regions`.
    async fn create_with(
        flags: &[&str],
        answer: fn(usize, &str) -> Result<Option<String>, bool>,
        scratch: Option<u32>,
        regions: Regions,
    ) -> (anyhow::Result<Created>, Vec<serde_json::Value>) {
        use axum::Json;
        use axum::http::Uri;
        use axum::routing::{get, post};
        use serde_json::{Value, json};
        let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = bodies.clone();
        let create = move |Json(body): Json<Value>| async move {
            let number = {
                let mut seen = seen.lock().unwrap();
                seen.push(body.clone());
                seen.len()
            };
            let name = match answer(number, body["name"].as_str().unwrap()) {
                Ok(name) => name,
                Err(reusable) => {
                    let body =
                        json!({"error": "taken", "code": "name_taken", "id_reusable": reusable});
                    return (axum::http::StatusCode::CONFLICT, Json(body));
                }
            };
            let init = body["init_data"].as_str().unwrap();
            let init = crate::machine::initdata::check(init).unwrap();
            let mut machine = json!({
                "id": body["id"], "owner": mock::OWNER, "status": "pending",
                "init_data_sha256": init.host_data_hex(),
                "spec": {"image": body["image"], "vcpus": 1, "memory_mb": 1024},
            });
            if let Some(name) = name {
                machine["name"] = name.into();
            }
            if let Some(size) = scratch {
                machine["spec"]["scratch_gib"] = size.into();
            }
            if let Some(region) = regions.answered {
                machine["region"] = region.into();
            }
            (axum::http::StatusCode::CREATED, Json(machine))
        };
        let template = |uri: Uri| async move {
            let served = match uri.query() {
                None => template::tests::served(),
                Some(query) => {
                    assert_eq!(query, "scratch_gib=8");
                    template::tests::served_scratch(8, |_| {})
                }
            };
            Json(json!({"template": served.template, "placeholders": served.placeholders}))
        };
        let app = axum::Router::new()
            .route("/v1/machines", post(create))
            .route("/v1/pod-template", get(template))
            .route(
                "/v1/account",
                get(move || async move {
                    Json(json!({"owner": mock::OWNER, "regions": regions.listed}))
                }),
            );
        let base = crate::test_support::serve(app).await;
        let token = crate::machine::config::Token::new("tok-1").unwrap();
        let client = Client::new(&base, token)
            .unwrap()
            .with_region(regions.chosen.map(Into::into));
        let files = tempfile::tempdir().unwrap();
        let site = Site {
            registry: push::DEFAULT_REGISTRY.to_owned(),
            tokens: kbs::default_registry_origin().unwrap(),
            machines: files.path().to_owned(),
        };
        let image = format!("example.invalid/a@sha256:{}", "0".repeat(64));
        let args = parse_args(&image, flags);
        let mut term = Script {
            interactive: true,
            answer: "y\n",
            ..Script::default()
        };
        let created = run_in(&client, args, &mut term, &Fixed, &site, None, &mut desk()).await;
        let bodies = bodies.lock().unwrap().clone();
        (created, bodies)
    }

    #[tokio::test]
    async fn create_sends_explicit_or_generated_name_and_checks_the_answer() {
        let same = |_: usize, name: &str| Ok(Some(name.to_owned()));
        for (flags, explicit) in [(&["--name", "web"][..], Some("web")), (&[][..], None)] {
            let (created, bodies) = create_answered(flags, same).await;
            let name = created.unwrap().machine.name;
            assert_eq!(bodies[0]["name"], name.as_str());
            match explicit {
                Some(want) => assert_eq!(name, want),
                None => assert_eq!(name.split('-').count(), 3, "{name}"),
            }
            for answer in [|_, _: &str| Ok(None), |_, _: &str| Ok(Some("db".into()))] {
                let (created, bodies) = create_answered(flags, answer).await;
                let (id, sent) = (bodies[0]["id"].as_str().unwrap(), &bodies[0]["name"]);
                let err = created.err().expect("another name").to_string();
                assert!(err.contains(&format!("machine {id} ")), "{err}");
                assert!(err.ends_with(&format!("want {sent}; delete it")), "{err}");
            }
        }
    }

    #[tokio::test]
    async fn create_sends_the_scratch_size_and_checks_the_answer() {
        let same = |_: usize, name: &str| Ok(Some(name.to_owned()));
        for scratch in [Some(8), None, Some(4)] {
            let (created, bodies) = create_with(&["--scratch-gib", "8"], same, scratch, AMS).await;
            assert_eq!(bodies[0]["scratch_gib"], 8);
            if scratch == Some(8) {
                assert_eq!(created.unwrap().machine.spec.scratch_gib, 8);
            } else {
                let err = created.err().expect("another scratch size").to_string();
                assert!(err.contains("different scratch size"), "{err}");
            }
        }
    }

    #[tokio::test]
    async fn create_never_lands_in_another_region_without_an_error() {
        const ALL: &[&str] = &["ams", "abc"];
        let run = async |chosen, listed, answered| {
            let same = |_: usize, name: &str| Ok(Some(name.to_owned()));
            let regions = Regions {
                chosen,
                listed,
                answered,
            };
            let (created, bodies) = create_with(&[], same, None, regions).await;
            (created.map(|c| c.dir).map_err(|e| format!("{e:#}")), bodies)
        };
        let (dir, bodies) = run(Some("abc"), ALL, Some("abc")).await;
        assert!(dir.unwrap().to_string_lossy().ends_with("-abc"));
        assert_eq!(bodies[0]["region"], "abc");

        // An API without regions, or without this one, gets no create.
        for listed in [&[][..], &["ams"]] {
            let (dir, bodies) = run(Some("abc"), listed, None).await;
            assert!(dir.unwrap_err().contains("region"));
            assert!(bodies.is_empty());
        }
        for (answered, wanted) in [(Some("ams"), " --region ams"), (None, "")] {
            let (dir, bodies) = run(Some("abc"), ALL, answered).await;
            let id = bodies[0]["id"].as_str().unwrap();
            let err = dir.unwrap_err();
            let end = format!("triton machine delete {id}{wanted}");
            assert!(err.ends_with(&end), "{err}");
        }

        // Without a choice nothing is created.
        for (listed, end) in [(ALL, "available regions: ams, abc"), (&[], "config file")] {
            let (dir, bodies) = run(None, listed, Some("ams")).await;
            let err = dir.unwrap_err();
            for way in ["--region", "TRITON_REGION", "region = "] {
                assert!(err.contains(way), "{err}");
            }
            assert!(err.ends_with(end), "{err}");
            assert!(bodies.is_empty());
        }
    }

    #[tokio::test]
    async fn a_taken_generated_name_is_replaced_for_the_same_machine() {
        let second = |number: usize, name: &str| match number {
            1 => Err(true),
            _ => Ok(Some(name.to_owned())),
        };
        let (created, bodies) = create_answered(&[], second).await;
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[1]["name"], created.unwrap().machine.name.as_str());
        assert_eq!(bodies[0]["id"], bodies[1]["id"]);
        // The policy of each request is made for the name in it.
        for body in bodies {
            let init = body["init_data"].as_str().unwrap();
            let init = crate::machine::initdata::check(init).unwrap();
            let doc: toml::Table = init.toml.parse().unwrap();
            let pod = doc["data"]["policy.rego"].as_str().unwrap();
            let pod: serde_json::Value = serde_json::from_str(pod).unwrap();
            assert_eq!(pod["spec"]["hostname"], body["name"]);
        }
    }

    #[tokio::test]
    async fn a_create_with_a_taken_name_ends() {
        let reusable = |_: usize, _: &str| Err(true);
        let used = |_: usize, _: &str| Err(false);
        for (flags, answer, requests) in [
            (&[][..], reusable as fn(usize, &str) -> _, NAME_TRIES),
            (&[], used, 1),
            (&["--name", "web"], reusable, 1),
        ] {
            let (created, bodies) = create_answered(flags, answer).await;
            assert_eq!(bodies.len(), requests);
            let err = format!("{:#}", created.err().expect("a taken name"));
            assert!(err.contains("taken; use another --name"), "{err}");
        }
    }

    #[tokio::test]
    async fn a_refused_create_says_what_to_do() {
        use axum::http::StatusCode;
        use axum::routing::post;
        for (code, wanted) in [
            (
                "name_taken",
                "409 Conflict: refused; use another --name, or delete the machine that has it",
            ),
            (
                "id_taken",
                "409 Conflict: refused; run the command again, it makes a new machine ID",
            ),
            (
                "conflict",
                "409 Conflict: refused; run the command again, it makes a new machine ID",
            ),
            ("other", "409 Conflict: refused"),
        ] {
            let body = serde_json::json!({"error": "refused", "code": code, "id_reusable": false});
            let app = axum::Router::new().route(
                "/v1/machines",
                post(move || async move { (StatusCode::CONFLICT, axum::Json(body)) }),
            );
            let base = crate::test_support::serve(app).await;
            let token = crate::machine::config::Token::new("tok-1").unwrap();
            let client = Client::new(&base, token).unwrap();
            let spec = Spec {
                image: "i".into(),
                vcpus: 1,
                memory_mb: 512,
                scratch_gib: 0,
            };
            let request = CreateRequest {
                id: "0123456789abcdef",
                name: "web",
                spec: &spec,
                init_data: "",
                region: "ams",
            };
            let err = client.create(&request).await.unwrap_err().to_string();
            assert!(err.ends_with(wanted), "{err}");
        }
    }

    /// A stand-in for genpolicy that records each Pod it gets and makes no init-data.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<String>>);

    impl render::Render for Recorder {
        async fn init_data(
            &self,
            pod: &str,
            _: &str,
            _: Option<&crate::machine::registry::GenpolicyAuth<'_>>,
        ) -> anyhow::Result<render::Rendered> {
            self.0.lock().unwrap().push(pod.to_owned());
            bail!("the stand-in makes no init-data")
        }
    }

    /// Runs create for a pinned public image and returns the error and each Pod that genpolicy got.
    async fn create_recording(flags: &[&str], term: &mut Script) -> (String, Vec<String>) {
        let (api, _) = mock::serve("registry.ontriton.io").await;
        let api = api.with_region(Some("ams".into()));
        let image = format!("example.invalid/a@sha256:{}", "0".repeat(64));
        let args = parse_args(&image, flags);
        let genpolicy = Recorder::default();
        let site = Site::configured().unwrap();
        let run = run_in(&api, args, term, &genpolicy, &site, None, &mut desk()).await;
        let Err(err) = run else {
            panic!("a machine without init-data");
        };
        (format!("{err:#}"), genpolicy.0.into_inner().unwrap())
    }

    /// A registry on loopback that answers 401 with a Basic challenge. It records each request
    /// as method, path and `auth` or `-`.
    async fn registry() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let app = axum::Router::new().fallback(move |m: Method, u: Uri, h: HeaderMap| {
            let s = s.clone();
            async move {
                let auth = match h.contains_key("authorization") {
                    true => "auth",
                    false => "-",
                };
                s.lock().unwrap().push(format!("{m} {} {auth}", u.path()));
                let challenge = [("www-authenticate", "Basic realm=\"registry\"")];
                (StatusCode::UNAUTHORIZED, challenge)
            }
        });
        (crate::test_support::serve_host(app).await, seen)
    }

    fn served_hash() -> String {
        template::Template::new(&template::tests::served())
            .unwrap()
            .sha384()
    }

    #[tokio::test]
    async fn plan_of_a_pinned_owned_image_only_reads_the_machine_api() {
        let site = Site {
            registry: push::DEFAULT_REGISTRY.to_owned(),
            tokens: kbs::default_registry_origin().unwrap(),
            machines: PathBuf::from("unused"),
        };
        let (api, seen) = mock::serve(push::DEFAULT_REGISTRY).await;
        let image = format!(
            "{}/{}/app@sha256:{}",
            site.registry,
            mock::OWNER,
            "0".repeat(64)
        );
        let plan = plan_in(
            &api,
            Input {
                ssh: Default::default(),
                image: image.clone(),
                vcpus: 3,
                memory_mb: 2048,
                scratch_gib: 0,
            },
            &site,
        )
        .await
        .unwrap();
        let output = serde_json::to_value(&plan).unwrap();
        let pod = &output["pod"];
        assert_eq!(output["image"], image);
        assert_eq!(output["template_sha384"], served_hash());
        assert_eq!(plan.preview_id, "0000000000000000");
        assert_eq!(pod["metadata"]["name"], "m-0000000000000000");
        assert_eq!(pod["metadata"]["labels"]["example/owner"], mock::OWNER);
        assert_eq!(
            pod["metadata"]["annotations"]["io.katacontainers.config.hypervisor.cc_init_data"],
            "${INIT_DATA}"
        );
        let container = &pod["spec"]["containers"][0];
        assert_eq!(container["image"], image);
        assert_eq!(container["resources"]["requests"]["cpu"], "3");
        assert_eq!(container["resources"]["limits"]["memory"], "2048Mi");
        assert_eq!(
            *seen.lock().unwrap(),
            [("pod-template".into(), serde_json::Value::Null)]
        );
    }

    #[tokio::test]
    async fn plan_of_a_tag_fetches_only_the_manifest() {
        use axum::http::Method;
        use triton_machine_image::Digest;

        const MANIFEST: &str = r#"{"schemaVersion":2}"#;
        let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/v2/example/app/manifests/latest",
            axum::routing::get(move |method: Method| async move {
                send.send(method).unwrap();
                MANIFEST
            }),
        );
        let host = crate::test_support::serve_host(app).await;
        let (api, seen) = mock::serve(push::DEFAULT_REGISTRY).await;
        let plan = plan_in(
            &api,
            Input {
                ssh: Default::default(),
                image: format!("{host}/example/app:latest"),
                vcpus: 1,
                memory_mb: 1024,
                scratch_gib: 0,
            },
            &Site {
                registry: push::DEFAULT_REGISTRY.to_owned(),
                tokens: kbs::default_registry_origin().unwrap(),
                machines: PathBuf::from("unused"),
            },
        )
        .await
        .unwrap();
        assert_eq!(receive.try_recv().unwrap(), Method::GET);
        assert_eq!(
            plan.image,
            format!("{host}/example/app@{}", Digest::of(MANIFEST.as_bytes()))
        );
        assert_eq!(plan.pod["spec"]["containers"][0]["image"], plan.image);
        assert_eq!(
            *seen.lock().unwrap(),
            [("pod-template".into(), serde_json::Value::Null)]
        );
    }

    #[tokio::test]
    async fn create_asks_for_one_short_pull_token_and_writes_nothing_to_a_kbs() {
        // A registry on loopback takes the realm probe, so the test reaches no other host.
        let (host, probes) = registry().await;
        let (api, seen) = mock::serve(host.clone().leak()).await;
        let api = api.with_region(Some("ams".into()));
        let digest = "0".repeat(64);
        let image = format!("{host}/{}/app@sha256:{digest}", mock::OWNER);
        let hash = served_hash();
        let args = parse_args(&image, &["--accept-pod", &hash]);
        let site = Site {
            registry: host.clone(),
            tokens: reqwest::Url::parse(&format!("http://{host}")).unwrap(),
            machines: PathBuf::from("unused"),
        };
        // The run goes past the review and stops at the stand-in for genpolicy.
        let genpolicy = Recorder::default();
        let run = run_in(
            &api,
            args,
            &mut Script::default(),
            &genpolicy,
            &site,
            None,
            &mut desk(),
        )
        .await;
        let err = format!("{:#}", run.err().unwrap());
        assert!(err.contains("stand-in"), "{err}");
        assert_eq!(genpolicy.0.lock().unwrap().len(), 1);
        // The probe ran once before genpolicy, and it carried no credential.
        assert_eq!(*probes.lock().unwrap(), ["GET /v2/ -"]);
        let seen = seen.lock().unwrap();
        let tokens = seen.iter().filter(|(what, _)| what == "registry-token");
        let tokens: Vec<_> = tokens.map(|(_, body)| body.clone()).collect();
        assert_eq!(
            tokens,
            [serde_json::json!({"scope": "pull", "ttl_seconds": 3600})]
        );
        assert!(
            seen.iter().all(|(what, _)| what != "kbs-ticket"),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn ssh_keys_reach_review_and_genpolicy_in_file_order() {
        let mut term = Script {
            interactive: true,
            answer: "y\n",
            ..Script::default()
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let key = crate::machine::ssh::tests::key(1);
        std::fs::write(file.path(), format!("{key} comment")).unwrap();
        let (error, pods) = create_recording(
            &["--ssh-public-key", file.path().to_str().unwrap()],
            &mut term,
        )
        .await;
        assert!(error.contains("stand-in"), "{error}");
        assert_eq!(pods, term.shown);
        let pod: serde_json::Value = serde_json::from_str(&pods[0]).unwrap();
        assert_eq!(pod["spec"]["containers"][0]["env"][0]["value"], key);
    }

    #[tokio::test]
    async fn genpolicy_gets_exactly_the_pod_that_was_accepted() {
        // A typed yes: genpolicy gets the string that the terminal showed.
        let mut term = Script {
            interactive: true,
            answer: "y\n",
            ..Script::default()
        };
        let (err, pods) = create_recording(&[], &mut term).await;
        assert!(err.contains("stand-in"), "{err}");
        assert_eq!(pods, term.shown);
        assert_eq!(pods.len(), 1);
        // It holds what the API put in the template, not only what the CLI filled.
        let pod: serde_json::Value = serde_json::from_str(&pods[0]).unwrap();
        let groups = &pod["spec"]["securityContext"]["supplementalGroups"];
        assert_eq!(*groups, serde_json::json!([10]));
        assert_eq!(pod["spec"]["restartPolicy"], "Never");
        assert_eq!(pod["metadata"]["labels"]["example/owner"], mock::OWNER);
        // The pinned hash: genpolicy gets the string that was printed for the record.
        let mut term = Script::default();
        let (err, pods) = create_recording(&["--accept-pod", &served_hash()], &mut term).await;
        assert!(err.contains("stand-in"), "{err}");
        assert_eq!(pods, [term.notes[0].clone()]);
        assert_eq!(term.asked, 0);
        assert!(
            term.notes
                .iter()
                .any(|n| n.contains("accepted by --accept-pod"))
        );
    }

    #[tokio::test]
    async fn genpolicy_never_runs_over_a_pod_that_was_not_accepted() {
        let other = "0".repeat(96);
        let at_terminal = |answer| Script {
            interactive: true,
            answer,
            ..Script::default()
        };
        let need_hash = format!("--accept-pod {}", served_hash());
        let cases: [(&[&str], Script, &str); 5] = [
            (&[], at_terminal("n\n"), "not accepted"),
            (&[], at_terminal("\n"), "not accepted"),
            (&[], at_terminal("maybe\n"), "not accepted"),
            (&[], Script::default(), &need_hash),
            (
                &["--accept-pod", &other],
                at_terminal("y\n"),
                "not the accepted",
            ),
        ];
        for (flags, mut term, want) in cases {
            let (err, pods) = create_recording(flags, &mut term).await;
            assert!(err.contains(want), "{flags:?}: {err}");
            assert!(pods.is_empty(), "{flags:?}: {pods:?}");
        }
    }

    #[tokio::test]
    async fn an_image_in_another_machine_registry_needs_no_pull_token_of_the_api() {
        // The API issues tokens for its own host, which `mint_local_pull` refuses.
        let (api, seen) = mock::serve("registry.example").await;
        let api = api.with_region(Some("ams".into()));
        let digest = "0".repeat(64);
        let image = format!("registry.example/{}/app@sha256:{digest}", mock::OWNER);
        let hash = served_hash();
        let args = parse_args(&image, &["--accept-pod", &hash]);
        let genpolicy = Recorder::default();
        let mut term = Script::default();
        let site = Site {
            registry: "registry.example".to_owned(),
            tokens: kbs::default_registry_origin().unwrap(),
            machines: PathBuf::from("unused"),
        };
        let run = run_in(&api, args, &mut term, &genpolicy, &site, None, &mut desk()).await;
        // Docker credentials serve: the run reaches genpolicy and asks the API for no token.
        let err = format!("{:#}", run.err().unwrap());
        assert!(err.contains("stand-in"), "{err}");
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().all(|(what, _)| what != "registry-token"),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn genpolicy_gets_a_short_credential_and_never_the_one_for_the_kbs() {
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        let origin = kbs::default_registry_origin().unwrap();
        assert!(local_pull(&api, false, &origin).await.unwrap().is_none());
        assert!(seen.lock().unwrap().is_empty());
        assert!(local_pull(&api, true, &origin).await.unwrap().is_some());
        let want = serde_json::json!({"scope": "pull", "ttl_seconds": 3600});
        let want = [("registry-token".to_owned(), want)];
        assert_eq!(*seen.lock().unwrap(), want);
        // `machine policy` mints the same one-hour credential.
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        kbs::mint_local_pull(&api).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), want);
    }
}
