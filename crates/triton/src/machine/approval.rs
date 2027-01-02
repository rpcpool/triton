//! Approvals of Machines, and the space of the secrets that a Machine stores itself. An approval
//! lets one exact Machine read protected secrets. A handover gives the space to a new version.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use serde_json::json;
use toml::Table;
use triton_approval::{GroupId, Handover, Space, Statement};

use super::api::{self, Client, Machine};
use super::initdata::{self, InitData};
use super::{kbs, store};
use crate::kbs::protect::{Approval, Approve, Holder, Move, NotMoved, PAUSES};
use crate::kbs::verify::TrustArgs;
use crate::kbs::write::{Kind, Resource, Unconfirmed};
use crate::key::group::{Desk, Group, Groups, needed};
use crate::key::ring::Ring;
use crate::secret::{Session, parse_full};

/// The longest wait for a Machine to stop.
const STOP_LIMIT: Duration = Duration::from_secs(300);
const STOP_POLL: Duration = Duration::from_secs(2);

#[derive(clap::Subcommand)]
pub enum Command {
    /// List the machines that your keys approved.
    #[command(visible_alias = "list")]
    Ls(TrustArgs),
    /// Withdraw the approval of a machine. It cannot start with its protected secrets again.
    Rm {
        /// The host data of the machine: 64 hex characters.
        host_data: String,
        #[command(flatten)]
        trust: TrustArgs,
    },
}

#[derive(clap::Args)]
pub struct HandoverArgs {
    /// The machine that holds the secrets now.
    id: String,
    /// The version of the same machine that gets them.
    #[arg(long, value_name = "ID")]
    to: String,
    #[command(flatten)]
    pub trust: TrustArgs,
}

/// A resource type and a name.
pub type Named = (Kind, String);

/// The key groups of the account, and the form of each `--secret` value. Without a session, the
/// KBS has no protected secrets and each value is an unprotected one.
pub async fn find_secrets(
    s: Option<&Session>,
    ring: &Ring,
    secrets: &[String],
) -> anyhow::Result<(Groups, Vec<Named>)> {
    let (groups, listed) = match s {
        None => (Groups::default(), Vec::new()),
        Some(s) => (
            Groups::read(s, ring).await?,
            s.writer.list(&s.ticket, &s.owner).await?,
        ),
    };
    let found = select(secrets, &listed, &groups)?;
    Ok((groups, found))
}

/// Finds the form of each `--secret` value in the names that the KBS holds.
pub fn select(
    secrets: &[String],
    listed: &[Resource],
    groups: &Groups,
) -> anyhow::Result<Vec<Named>> {
    secrets.iter().map(|s| find(s, listed, groups)).collect()
}

fn find(wanted: &str, listed: &[Resource], groups: &Groups) -> anyhow::Result<Named> {
    if wanted.contains('/') {
        let (kind, name) = parse_full(wanted)?;
        if let Some(group) = kind.group() {
            groups.get(group)?;
            let held = |r: &Resource| r.kind == kind.to_string() && r.tag == name;
            ensure!(listed.iter().any(held), "the KBS holds no secret {wanted}");
        }
        return Ok((kind, name));
    }
    let forms = listed.iter().filter(|r| r.tag == wanted);
    let forms: Vec<Kind> = forms.filter_map(|r| r.kind.parse().ok()).collect();
    let forms: Vec<Kind> = forms
        .into_iter()
        .filter(|k| matches!(k, Kind::Secret | Kind::ProtectedSecret(_)))
        .collect();
    match forms.as_slice() {
        [] => Ok((Kind::Secret, wanted.to_owned())),
        [one] => {
            if let Some(group) = one.group() {
                groups.get(group)?;
            }
            Ok((one.clone(), wanted.to_owned()))
        }
        _ => {
            let names: Vec<_> = forms
                .iter()
                .map(|k| format!("--secret {k}/{wanted}"))
                .collect();
            bail!(
                "secret {wanted} exists in several forms. Name one in full: {}",
                names.join(" or ")
            )
        }
    }
}

/// The record of the Machine `id`. A Machine in another region than the chosen one is an error,
/// so "not found" means that no region has it.
async fn record(client: &Client, id: &str) -> anyhow::Result<Machine> {
    let found = client.get(id).await;
    if let (Err(e), Some(chosen)) = (&found, client.region())
        && api::not_found(e)
    {
        let other = client.clone().with_region(None).get(id).await;
        match other {
            Ok(m) => bail!(
                "machine {id} is in region {}, not {chosen}",
                m.region.as_deref().unwrap_or("unknown")
            ),
            Err(e) if !api::not_found(&e) => {
                return Err(e).context("look for the machine in the other regions");
            }
            Err(_) => {}
        }
    }
    found
}

/// A Machine as its init-data describes it.
#[derive(Debug)]
pub struct Version {
    pub id: String,
    pub init: InitData,
    /// The key group that can hand its own secrets over.
    pub group: Option<GroupId>,
    /// The space of its own secrets. Only the holder of the space can use it.
    pub space: Space,
    /// Whether the init-data names the space, so this is no first version.
    pub names_space: bool,
    resources: Vec<String>,
    /// The KBS in the init-data. None for a Machine without one.
    pub kbs_url: Option<String>,
    /// Whether `create` saved this HOST_DATA on this computer.
    local: bool,
    /// The region of the Machine, when it is known.
    region: Option<String>,
}

impl Version {
    pub fn parse(id: &str, owner: &str, init: InitData, local: bool) -> anyhow::Result<Self> {
        let doc: Table = init.toml.parse().context("parse the init-data")?;
        let data = doc.get("data").and_then(|d| d.as_table());
        let data = data.context("the init-data has no [data]")?;
        let text = |key: &str| data.get(key).and_then(|v| v.as_str());
        ensure!(
            text(kbs::MACHINE_KEY) == Some(id) && text(kbs::OWNER_KEY) == Some(owner),
            "the init-data of machine {id} names another machine or account"
        );
        let cdh = text("cdh.toml").and_then(|t| t.parse::<Table>().ok());
        let url = cdh
            .as_ref()
            .and_then(|c| c.get("kbc")?.get("url")?.as_str());
        let resources = text(kbs::RESOURCES_KEY).unwrap_or_default().split(',');
        let resources = resources.filter(|r| !r.is_empty()).map(str::to_owned);
        Ok(Self {
            id: id.to_owned(),
            group: text(kbs::GROUP_KEY).map(str::parse).transpose()?,
            names_space: data.contains_key(kbs::SPACE_KEY),
            space: match text(kbs::SPACE_KEY) {
                Some(space) => space.parse()?,
                None => Space::of_first(&init.host_data),
            },
            resources: resources.collect(),
            kbs_url: url.map(str::to_owned),
            init,
            local,
            region: None,
        })
    }

    /// Finds the region of `id`, and reads its init-data from the files of this computer, or else
    /// from the API. That text must have the hash in the local files when there is one.
    pub async fn load(
        root: &Path,
        client: &Client,
        id: &str,
        owner: &str,
    ) -> anyhow::Result<Option<Self>> {
        ensure!(
            api::valid_id(id),
            "machine ID must be 16 lowercase hex characters"
        );
        let record = record(client, id).await;
        let region = match &record {
            Ok(machine) => machine.region.clone(),
            Err(e) if !api::not_found(e) => return record.map(|_| None),
            Err(_) => match client.region() {
                Some(region) => Some(region.to_owned()),
                None => store::local_region(root, id)?,
            },
        };
        let dir = store::dir(root, id, region.as_deref())?;
        let located = |version| Self { region, ..version };
        let read = |name| std::fs::read_to_string(dir.join(name)).ok();
        let hash = read(store::HOST_DATA).map(|h| h.trim().to_owned());
        let fits = |init: &InitData| hash.as_ref().is_none_or(|h| init.host_data_hex() == *h);
        if hash.is_some()
            && let Some(init) = read(store::INIT_DATA).and_then(|t| initdata::check(&t).ok())
            && fits(&init)
        {
            return Self::parse(id, owner, init, true).map(|v| Some(located(v)));
        }
        let Some(text) = record?.init_data else {
            return Ok(None);
        };
        let init = initdata::check(&text).context("the machine's init-data")?;
        ensure!(
            fits(&init),
            "the API has other init-data for machine {id} than this computer saved"
        );
        Self::parse(id, owner, init, hash.is_some()).map(|v| Some(located(v)))
    }

    /// `client` for the region of this Machine.
    fn client(&self, client: &Client) -> Client {
        client.clone().with_region(self.region.clone())
    }

    fn host_data(&self) -> String {
        self.init.host_data_hex()
    }

    /// The number of the record that makes this Machine the holder of its space: 0 without one.
    fn holds(&self, holders: &[Holder]) -> Option<u32> {
        match holders.iter().find(|h| h.space == self.space.as_str()) {
            Some(h) => (h.host_data == self.host_data()).then_some(h.number),
            None => (self.space == Space::of_first(&self.init.host_data)).then_some(0),
        }
    }

    /// Init-data counts only when this computer saved its hash, or a key group of the customer
    /// approved it.
    fn check_trusted(&self, groups: &Groups, approvals: &[Approval]) -> anyhow::Result<()> {
        let approved = approvals.iter().any(|a| {
            a.host_data == self.host_data() && groups.known.iter().any(|g| g.id.as_str() == a.group)
        });
        ensure!(
            self.local || approved,
            "this computer did not create machine {}, and none of your keys approved it. So its \
             init-data from the API cannot be trusted",
            self.id
        );
        Ok(())
    }

    fn check_kbs(&self, s: &Session) -> anyhow::Result<()> {
        ensure!(
            self.kbs_url.as_deref() == Some(s.url.as_str()),
            "machine {} uses the KBS {}, and this command uses {}. Select it with --series",
            self.id,
            self.kbs_url.as_deref().unwrap_or("none"),
            s.url
        );
        Ok(())
    }
}

/// The space that a new version takes over, and the Machine that holds it now.
pub struct Take {
    pub old: Version,
    pub group: Group,
    number: u32,
}

impl Take {
    /// Checks that `old` holds its space and that one of your groups can move it.
    pub async fn plan(
        s: &Session,
        root: &Path,
        groups: &Groups,
        old: Version,
    ) -> anyhow::Result<Self> {
        let id = &old.id;
        old.check_kbs(s)?;
        old.check_trusted(groups, &s.writer.approvals(&s.ticket, &s.owner).await?)?;
        let holders = s.writer.holders(&s.ticket, &s.owner).await?;
        let Some(number) = old.holds(&holders) else {
            let holder = holders.iter().find(|h| h.space == old.space.as_str());
            let Some(holder) = holder.map(|h| h.host_data.as_str()) else {
                bail!("machine {id} does not hold its secrets. The machine before it holds them")
            };
            match store::hosts(root)?.get(holder) {
                Some(now) => {
                    bail!("machine {id} does not hold its secrets. Machine {now} holds them")
                }
                None => bail!(
                    "machine {id} does not hold its secrets. The machine with the host data {holder} holds them"
                ),
            }
        };
        let group = old.group.as_ref().with_context(|| {
            format!("machine {id} was created without a key group, so it can never hand its secrets over")
        })?;
        Ok(Self {
            group: groups.get(group)?,
            number: number + 1,
            old,
        })
    }

    /// Stops the old Machine in its region. Returns the arguments that start it again, or None
    /// when the API does not know it.
    pub async fn stop_old(&self, client: &Client) -> anyhow::Result<Option<String>> {
        let Version { id, region, .. } = &self.old;
        let known = stop(&self.old.client(client), id).await?;
        Ok(known.then(|| match region {
            Some(region) => format!("{id} --region {region}"),
            None => id.clone(),
        }))
    }

    /// Whether there is anything to hand over. Call it after the old Machine has stopped, which
    /// can write until then.
    pub async fn has_secrets(&self, s: &Session) -> anyhow::Result<bool> {
        Ok(self.number > 1 || !own_names(s, &self.old.space).await?.is_empty())
    }
}

/// Who holds the space after a handover that the KBS did not confirm.
#[derive(Debug)]
enum Left {
    Old(String),
    Other,
    /// Nobody knows, so the new Machine with this ID can be the holder.
    Unknown(String),
}

impl std::fmt::Display for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Old(id) => write!(f, "machine {id} still holds the secrets"),
            Self::Other => f.write_str("another machine holds the secrets now"),
            Self::Unknown(id) => write!(
                f,
                "the KBS did not confirm which machine holds the secrets. Machine {id} can hold them, \
                 so keep its local files and its approval"
            ),
        }
    }
}

impl std::error::Error for Left {}

/// Reads who holds the space after the handover to `new` failed with `error`. An unconfirmed one
/// can still take effect, so the old holder counts only after a clear refusal.
async fn read_back(
    client: &Client,
    s: &mut Session,
    take: &Take,
    id: &str,
    new: &str,
    error: anyhow::Error,
) -> anyhow::Result<()> {
    let space = take.old.space.as_str();
    let unsure = error.is::<Unconfirmed>();
    let mut pauses = PAUSES.iter();
    loop {
        if let Err(e) = s.renew(client).await {
            eprintln!("could not renew the KBS ticket: {e:#}");
        }
        let left = match s.writer.holders(&s.ticket, &s.owner).await {
            Err(_) => Left::Unknown(id.to_owned()),
            Ok(all) => match all.iter().find(|h| h.space == space) {
                Some(h) if h.host_data == new && h.number == take.number => return Ok(()),
                Some(h) if h.host_data == new => Left::Unknown(id.to_owned()),
                _ if take.old.holds(&all) != Some(take.number - 1) => Left::Other,
                _ if unsure => Left::Unknown(id.to_owned()),
                _ => Left::Old(take.old.id.clone()),
            },
        };
        match pauses.next() {
            Some(pause) if matches!(left, Left::Unknown(_)) => tokio::time::sleep(*pause).await,
            _ => return Err(error.context(left)),
        }
    }
}

/// Adds the next step to the error of a handover. `stopped` comes from [`Take::stop_old`], and
/// `unknown` is the step when the new Machine can hold the secrets.
pub fn next_step(e: anyhow::Error, stopped: Option<&str>, unknown: String) -> anyhow::Error {
    match (e.downcast_ref::<Left>(), stopped) {
        (Some(Left::Unknown(_)), _) => e.context(unknown),
        (Some(Left::Other), _) | (_, None) => e,
        (_, Some(id)) => e.context(format!(
            "the old machine is stopped. `triton machine start {id}` starts it again"
        )),
    }
}

async fn own_names(s: &Session, space: &Space) -> anyhow::Result<Vec<String>> {
    let kind = Kind::Own(space.clone()).to_string();
    let listed = s.writer.list(&s.ticket, &s.owner).await?;
    let own = listed.into_iter().filter(|r| r.kind == kind);
    Ok(own.map(|r| r.tag).collect())
}

/// Signs the approval of the Machine `id` once and stores it for each group. With `take`, the
/// last request also makes the Machine the holder of the space.
pub async fn approve(
    client: &Client,
    s: &mut Session,
    desk: &mut Desk,
    id: &str,
    init: &InitData,
    groups: &[Group],
    take: Option<&Take>,
) -> anyhow::Result<()> {
    let statement = s.scoped(|scope| match take {
        None => Statement::approval(scope, id, &init.host_data),
        Some(take) => {
            let handover = Handover {
                space: &take.old.space,
                number: take.number,
                holder_sha256: &take.old.init.host_data,
            };
            Statement::handover(scope, id, &init.host_data, handover)
        }
    })?;
    // The group of the old Machine comes last: its request moves the space.
    let last = take.map(|t| &t.group);
    let others = groups.iter().filter(|g| last.is_none_or(|l| l.id != g.id));
    let groups: Vec<&Group> = others.chain(last).collect();
    let sets: Vec<_> = groups.iter().map(|g| &g.keys).collect();
    let version = Version::parse(id, &s.owner, init.clone(), true)?;
    eprintln!(
        "approve machine {id} with host data {}",
        init.host_data_hex()
    );
    for group in &groups {
        eprintln!("  for key group {}", group.id);
    }
    for resource in &version.resources {
        eprintln!("  can read {resource}");
    }
    if let Some(Take { old, number, .. }) = take {
        eprintln!(
            "  takes the secrets in space {} from machine {} with host data {}, handover {number}",
            old.space,
            old.id,
            old.host_data()
        );
    }
    let signed = desk.sign_for(&statement, &sets)?;
    s.renew(client).await?;
    for group in &groups {
        group.start(s).await?;
    }
    let moved = take.map(|t| Move {
        space: t.old.space.to_string(),
        number: t.number,
        holder: t.old.host_data(),
    });
    let host_data = init.host_data_hex();
    let mut stored: Vec<&str> = Vec::new();
    for (group, by) in groups.iter().zip(&signed) {
        let request = Approve {
            group: &group.id,
            keys: &group.keys,
            by,
            machine: id,
            host_data: &host_data,
            handover: moved.as_ref(),
        };
        let sent = match take.filter(|t| t.group.id == group.id) {
            None => s.writer.approve(&s.ticket, &s.owner, &request).await,
            Some(t) => {
                let old = &t.old.init.encoded;
                let moved = s.writer.hand_over(&s.ticket, &s.owner, &request, old);
                match moved.await {
                    Err(e) => read_back(client, s, t, id, &host_data, e).await,
                    moved => moved,
                }
            }
        };
        sent.map_err(|e| name_stored(e, &stored, &host_data))?;
        stored.push(group.id.as_str());
    }
    Ok(())
}

/// Names the approvals that the KBS stored before `e`. A Machine that can hold the space keeps
/// them, and [`offer_withdrawal`] covers a handover that lost.
fn name_stored(e: anyhow::Error, stored: &[&str], host_data: &str) -> anyhow::Error {
    let keep = matches!(e.downcast_ref(), Some(Left::Unknown(_)));
    if stored.is_empty() || keep || e.is::<NotMoved>() {
        return e;
    }
    e.context(format!(
        "the KBS stored the approval of this machine for key group {} before this error. \
         `triton machine approval rm {host_data}` withdraws every approval of this machine",
        stored.join(", ")
    ))
}

/// Withdraws every approval of the Machine with this HOST_DATA, and returns how many there were.
pub async fn withdraw(s: &Session, host_data: &str) -> anyhow::Result<usize> {
    let approvals = s.writer.approvals(&s.ticket, &s.owner).await?;
    let mut count = 0;
    for approval in approvals.iter().filter(|a| a.host_data == host_data) {
        s.writer.withdraw(&s.ticket, &s.owner, approval).await?;
        count += 1;
    }
    Ok(count)
}

/// Offers to withdraw the approval of a Machine that lost the race for a space. A Machine with an
/// approval in `before`, the list from before the handover, needs it to start again and keeps it.
pub async fn offer_withdrawal(
    s: &Session,
    desk: &mut Desk,
    err: &anyhow::Error,
    host_data: &str,
    before: &[Approval],
) {
    if !err.is::<NotMoved>()
        || matches!(err.downcast_ref(), Some(Left::Unknown(_)))
        || before.iter().any(|a| a.host_data == host_data)
    {
        return;
    }
    let question = "The new machine can have an approval and holds no secrets. Withdraw it?";
    if !desk.device.confirm(question).unwrap_or(false) {
        eprintln!("`triton machine approval rm {host_data}` withdraws it later");
    } else if let Err(e) = withdraw(s, host_data).await {
        eprintln!(
            "could not withdraw the approval: {e:#}. Try `triton machine approval rm {host_data}`"
        );
    }
}

/// Stops the Machine and waits until it has stopped. False when the API does not know it.
pub async fn stop(client: &Client, id: &str) -> anyhow::Result<bool> {
    let started = tokio::time::Instant::now();
    let mut asked = false;
    loop {
        let machine = match client.get(id).await {
            Err(e) if api::not_found(&e) => return Ok(false),
            machine => machine?,
        };
        if machine.status == "stopped" {
            return Ok(true);
        }
        if !asked {
            eprintln!("stopping machine {id}");
            client.stop(id).await?;
            asked = true;
            continue;
        }
        ensure!(
            started.elapsed() < STOP_LIMIT,
            "machine {id} is {} and did not stop in {} seconds",
            machine.status,
            STOP_LIMIT.as_secs()
        );
        tokio::time::sleep(STOP_POLL).await;
    }
}

/// `triton machine handover`.
pub async fn handover(
    client: &Client,
    s: &mut Session,
    desk: &mut Desk,
    root: &Path,
    args: &HandoverArgs,
) -> anyhow::Result<String> {
    desk.device.ready()?;
    s.require_protection()?;
    let load = async |id: &str| {
        let version = Version::load(root, client, id, &s.owner).await?;
        version.with_context(|| format!("machine {id} has no init-data"))
    };
    let (old, new) = (load(&args.id).await?, load(&args.to).await?);
    ensure!(
        old.id != new.id && old.host_data() != new.host_data(),
        "--to names the machine {} itself, so there is nothing to hand over. Nothing changed",
        old.id
    );
    ensure!(
        old.space == new.space,
        "machines {} and {} are not versions of the same machine",
        old.id,
        new.id
    );
    let groups = Groups::read(s, &desk.ring).await?;
    let approvals = s.writer.approvals(&s.ticket, &s.owner).await?;
    new.check_kbs(s)?;
    new.check_trusted(&groups, &approvals)?;
    let take = Take::plan(s, root, &groups, old).await?;
    let kinds = new.resources.iter();
    let kinds = kinds.filter_map(|r| r.split_once('/')?.0.parse().ok());
    let needs = needed(&kinds.collect::<Vec<Kind>>());
    let needs: Vec<Group> = needs
        .iter()
        .map(|g| groups.get(g))
        .collect::<Result<_, _>>()?;
    desk.ready(needs.iter().chain([&take.group]))?;
    let stopped = take.stop_old(client).await?;
    let done = async {
        s.renew(client).await?;
        ensure!(
            take.has_secrets(s).await?,
            "machine {} has no secrets to hand over",
            args.id
        );
        approve(client, s, desk, &new.id, &new.init, &needs, Some(&take)).await
    }
    .await;
    if let Err(e) = done {
        offer_withdrawal(s, desk, &e, &new.host_data(), &approvals).await;
        let again = "run the same handover again".to_owned();
        return Err(next_step(e, stopped.as_deref(), again));
    }
    Ok(new.host_data())
}

/// Deletes the Machine after its approvals and, when it holds its space, its own secrets. When
/// the KBS part fails, the Machine stays. `open` connects to the KBS in its init-data.
pub async fn delete(
    client: &Client,
    root: &Path,
    id: &str,
    mut confirm: impl FnMut(&str) -> anyhow::Result<bool>,
    open: impl AsyncFn(TrustArgs) -> anyhow::Result<Session>,
) -> anyhow::Result<()> {
    ensure!(
        api::valid_id(id),
        "machine ID must be 16 lowercase hex characters"
    );
    let owner = client.account().await.context("look up your account")?;
    let version = Version::load(root, client, id, &owner).await?;
    if version.is_none() {
        eprintln!(
            "note: neither this computer nor the API has the init-data of machine {id}, so this \
             command cannot clean up the KBS. Approvals of the machine and secrets that it stored \
             can remain there. `triton machine get {id} --json` shows its host data as \
             init_data_sha256. List them with `triton machine approval ls` and `triton secret ls`, \
             and remove them with `triton machine approval rm <host data>` and `triton secret rm \
             _machine.<space>/<name>`"
        );
    }
    let url = version.as_ref().and_then(|v| v.kbs_url.clone());
    let session = match url {
        Some(url) => {
            let trust = TrustArgs {
                series: None,
                url: Some(url),
                measurements: None,
            };
            let session = open(trust).await;
            Some(session.with_context(|| {
                format!(
                    "machine {id} is not deleted, because this command could not reach its KBS. \
                     Try again in a few minutes. Contact support if it still fails"
                )
            })?)
        }
        None => None,
    };
    // A KBS without protected secrets holds nothing of this Machine.
    let held = version.zip(session.filter(|s| s.too_old.is_none()));
    let mut question = format!("delete machine {id} and its record?");
    let mut holds = false;
    if let Some((version, s)) = &held {
        let holders = s.writer.holders(&s.ticket, &s.owner).await?;
        holds = version.holds(&holders).is_some();
        let count = own_names(s, &version.space).await?.len();
        question = match holds {
            true => format!(
                "delete machine {id}, its record, its approvals and every secret that it stored \
                 ({count} now)?"
            ),
            false => format!("delete machine {id}, its record and its approvals?"),
        };
    }
    ensure!(confirm(&question)?, "not deleted");
    let Some((version, mut s)) = held else {
        return client.delete(id).await;
    };
    let client = &version.client(client);
    let known = stop(client, id).await?;
    let cleaned = async {
        s.renew(client).await?;
        if !holds {
            let holders = s.writer.holders(&s.ticket, &s.owner).await?;
            ensure!(
                version.holds(&holders).is_none(),
                "the machine took secrets over after you confirmed"
            );
        }
        withdraw(&s, &version.host_data()).await?;
        if holds {
            clean(client, &mut s, &version).await?;
        }
        anyhow::Ok(())
    }
    .await;
    cleaned.with_context(|| {
        format!("machine {id} is stopped and not deleted, because the KBS cleanup failed. Run the command again, and contact support if it still fails")
    })?;
    match client.delete(id).await {
        Err(e) if !known && api::not_found(&e) => Ok(()),
        deleted => deleted,
    }
}

/// Deletes the own secrets of a stopped Machine until the KBS lists none.
async fn clean(client: &Client, s: &mut Session, version: &Version) -> anyhow::Result<()> {
    for _ in 0..5 {
        s.renew(client).await?;
        let names = own_names(s, &version.space).await?;
        if names.is_empty() {
            return Ok(());
        }
        for names in names.chunks(100) {
            s.renew(client).await?;
            for name in names {
                let (ticket, owner) = (&s.ticket, &s.owner);
                let host_data = version.host_data();
                let deleted = s
                    .writer
                    .clean_own(ticket, owner, &version.space, &host_data, name)
                    .await?;
                if !deleted {
                    eprintln!("a newer version took the secrets over, so they stay");
                    return Ok(());
                }
            }
        }
    }
    bail!("the KBS still lists secrets of the machine")
}

/// `triton machine approval`.
pub async fn run(client: &Client, command: Command, json: bool) -> anyhow::Result<()> {
    let (Command::Ls(trust) | Command::Rm { trust, .. }) = &command;
    let s = Session::open(client, trust).await?;
    s.require_protection()?;
    if let Command::Rm { host_data, .. } = &command {
        let count = withdraw(&s, host_data).await?;
        ensure!(count > 0, "no approval of {host_data}");
        if json {
            return super::print_json(&json!({ "host_data": host_data, "withdrawn": count }));
        }
        println!("withdrew the approval of {host_data}");
        return Ok(());
    }
    let approvals = s.writer.approvals(&s.ticket, &s.owner).await?;
    if json {
        return super::print_json(&approvals);
    }
    let local = store::hosts(&store::root()?)?;
    for a in &approvals {
        let machine = local.get(&a.host_data).map_or("-", String::as_str);
        println!("{}  machine {machine}  group {}", a.host_data, a.group);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
