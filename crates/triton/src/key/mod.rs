//! `triton key`: your hardware keys, and the groups in which any one of them is enough. A group
//! protects secrets from everyone without a key, Triton included.

pub mod device;
mod enclave;
mod fido2;
pub mod group;
pub mod ring;

use anyhow::{Context as _, bail, ensure};
use serde_json::json;
use triton_approval::{GroupId, KeySet, KeyType, Statement, verify_change};

use crate::kbs::protect::Approval;
use crate::kbs::verify::TrustArgs;
use crate::machine::{self, api::Client, store};
use crate::secret::Session;
use device::Make;
use group::{Desk, Group, Groups};
use ring::{Entry, Ring};

pub const EXAMPLES: &str = "\
Examples:
  # Make a key in a security key, and a backup in a second one
  triton key add yubikey --fido2
  triton key add backup --fido2

  # Protect a secret with them, and approve a machine that reads it. `triton machine image push`
  # prints the image with its digest
  triton secret put db-password --protect --from-file ./db-password.txt
  triton machine create --region <region> --secret db-password --image <image>@sha256:<digest>";

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub opts: machine::Opts,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Make a key in a hardware device. Each signature needs your PIN or finger.
    #[command(group = clap::ArgGroup::new("device").required(true))]
    Add {
        /// A name for the key: [a-z0-9][a-z0-9._-]{0,62}.
        name: String,
        /// A FIDO2 security key with a PIN, over USB.
        #[arg(long, group = "device")]
        fido2: bool,
        /// Touch ID, in the Secure Enclave of this Mac.
        #[arg(long, group = "device")]
        touch_id: bool,
    },
    /// List the keys of this computer with the lines that `triton key import` takes.
    #[command(visible_alias = "list")]
    Ls,
    /// Add a key that another computer made. With the full line of a security key, this computer
    /// can sign with it too.
    Import {
        /// A name for the key.
        name: String,
        /// The line that `triton key ls` prints there, or the public key alone.
        line: String,
    },
    /// Remove a key from this computer. Key groups keep it.
    Rm {
        name: String,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Show and change the key groups of your account.
    #[command(subcommand)]
    Group(GroupCommand),
}

#[derive(clap::Subcommand)]
pub enum GroupCommand {
    /// Show each group, its keys and what it protects.
    #[command(visible_alias = "list")]
    Ls {
        #[command(flatten)]
        trust: TrustArgs,
    },
    /// Add a key to a group. A key of the group signs, and the new key signs too.
    Add(Change),
    /// Remove a key from a group. Approvals that it signed stay until you withdraw them.
    Rm(Change),
}

#[derive(clap::Args)]
pub struct Change {
    /// The name of the key.
    name: String,
    /// The group ID, when you have several groups.
    #[arg(long)]
    group: Option<GroupId>,
    #[command(flatten)]
    trust: TrustArgs,
}

/// The compressed SEC1 point of `x || y` on P-256. Unused in a build without a device.
#[allow(dead_code)]
fn compress(xy: &[u8]) -> anyhow::Result<Vec<u8>> {
    ensure!(xy.len() == 64, "a P-256 point is 64 bytes");
    let mut point = vec![2 + (xy[63] & 1)];
    point.extend_from_slice(&xy[..32]);
    Ok(point)
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let json = args.opts.json;
    match args.command {
        Command::Add { name, fido2, .. } => {
            let make = if fido2 { Make::Fido2 } else { Make::TouchId };
            add(&mut Desk::open()?, &name, make)
        }
        Command::Ls => {
            let ring = Ring::open()?;
            if json {
                let keys = ring.entries.iter().map(|e| {
                    json!({"name": e.name, "key": e.key.as_str(), "line": e.line(), "can_sign": e.handle.is_some()})
                });
                return print_json(&keys.collect());
            }
            for e in &ring.entries {
                let note = if e.handle.is_some() {
                    ""
                } else {
                    "  (public line only)"
                };
                println!("{}  {}{note}", e.name, e.line());
            }
            Ok(())
        }
        Command::Import { name, line } => {
            let mut ring = Ring::open()?;
            ring.insert(Entry::parse(name, &line)?)?;
            ring.save()
        }
        Command::Rm { name, yes } => {
            let mut desk = Desk::open()?;
            let fido2 = desk.ring.get(&name)?.key.kind() == KeyType::Fido2P256;
            if !yes {
                let needs = match fido2 {
                    true => "its line from `triton key ls`, a security key",
                    false => "its entry, this computer",
                };
                let question =
                    format!("Remove {name}? Without {needs} can never sign with it again.");
                ensure!(desk.device.confirm(&question)?, "not removed");
            }
            desk.ring.entries.retain(|e| e.name != name);
            desk.ring.save()?;
            eprintln!("removed {name} here. To take it out of a group, use `triton key group rm`");
            Ok(())
        }
        Command::Group(command) => {
            let client = machine::client(&args.opts)?;
            let mut desk = Desk::open()?;
            match command {
                GroupCommand::Ls { trust } => {
                    let s = Session::open(&client, &trust).await?;
                    list(&s, &desk.ring, json).await
                }
                GroupCommand::Add(c) => {
                    let s = Session::open(&client, &c.trust).await?;
                    change(&client, s, &mut desk, c, true).await
                }
                GroupCommand::Rm(c) => {
                    let s = Session::open(&client, &c.trust).await?;
                    change(&client, s, &mut desk, c, false).await
                }
            }
        }
    }
}

fn print_json(v: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn add(desk: &mut Desk, name: &str, make: Make) -> anyhow::Result<()> {
    desk.device.ready()?;
    desk.ring.check_new(name)?;
    let own = |e: &&Entry| e.key.kind() == KeyType::EnclaveP256 && e.handle.is_some();
    if make == Make::TouchId
        && let Some(own) = desk.ring.entries.iter().find(own)
    {
        bail!(
            "this Mac has the Touch ID key {} already, and a second one is lost with the same Mac. \
             For a backup, add a security key with `triton key add backup --fido2`, or import the \
             key of another Mac with `triton key import`",
            own.name
        );
    }
    let (key, handle) = desk.device.create(make, name, &desk.ring.entries)?;
    let entry = Entry {
        name: name.to_owned(),
        key,
        handle: Some(handle),
    };
    let line = entry.line();
    desk.ring.insert(entry)?;
    desk.ring.save()?;
    println!("{name}  {line}");
    if make == Make::Fido2 {
        eprintln!(
            "Store this line with your backup key. It is not secret, and without it the security \
             key cannot sign for a key group. On another computer, run `triton key import {name} \
             <line>`"
        );
    }
    if desk.ring.entries.len() == 1 {
        eprintln!(
            "warning: this is your only key, and there is no reset when you lose it. Add a second \
             one in another device now: `triton key add backup --fido2`"
        );
    }
    Ok(())
}

async fn list(s: &Session, ring: &Ring, json: bool) -> anyhow::Result<()> {
    s.require_protection()?;
    let groups = Groups::read(s, ring).await?;
    let resources = s.writer.list(&s.ticket, &s.owner).await?;
    let approvals = s.writer.approvals(&s.ticket, &s.owner).await?;
    let known = groups.known.iter().map(|g| (&g.id, Some(&g.keys)));
    let unknown = groups.unknown.iter().map(|id| (id, None));
    let mut rows = Vec::new();
    for (id, keys) in known.chain(unknown) {
        let protects = resources.iter().filter(|r| {
            let kind = r.kind.parse::<crate::kbs::write::Kind>();
            kind.is_ok_and(|k| k.group() == Some(id))
        });
        let protects: Vec<String> = protects.map(|r| format!("{}/{}", r.kind, r.tag)).collect();
        let keys: Option<Vec<String>> =
            keys.map(|set| set.iter().map(|k| ring.name_of(k)).collect());
        let approved = approvals.iter().filter(|a| a.group == id.as_str()).count();
        if json {
            rows.push(json!({
                "group": id.as_str(), "keys": keys, "protects": protects, "approvals": approved,
            }));
            continue;
        }
        println!("group {id}");
        match keys {
            Some(keys) => println!("  keys       {}", keys.join(", ")),
            None => println!("  keys       unknown here: add them with `triton key import`"),
        }
        println!("  approvals  {approved}");
        for name in protects {
            println!("  protects   {name}");
        }
    }
    match json {
        true => print_json(&rows.into()),
        false => Ok(()),
    }
}

/// Adds the key to its group, or removes it.
async fn change(
    client: &Client,
    mut s: Session,
    desk: &mut Desk,
    args: Change,
    add: bool,
) -> anyhow::Result<()> {
    desk.device.ready()?;
    let entry = desk.ring.get(&args.name)?.clone();
    s.require_protection()?;
    let groups = Groups::read(&s, &desk.ring).await?;
    let group = pick(&groups, args.group.as_ref(), &entry, add)?;
    let mut keys: Vec<&str> = group.keys.iter().map(|k| k.as_str()).collect();
    if add {
        keys.push(entry.key.as_str());
    } else {
        keys.retain(|k| *k != entry.key.as_str());
        ensure!(
            !keys.is_empty(),
            "{} is the last key of the group",
            entry.name
        );
    }
    let new = KeySet::parse(&keys)?;
    let number = group.change + 1;
    let statement =
        s.scoped(|scope| Statement::key_change(scope, &group.id, number, &group.keys, &new))?;
    // A key that stays signs a removal, so a lost key can go.
    let stays = desk
        .ring
        .entries
        .iter()
        .any(|e| e.handle.is_some() && new.contains(&e.key) && group.keys.contains(&e.key));
    let added = KeySet::parse(&[entry.key.as_str()])?;
    let sets = match (add, stays) {
        (true, _) => vec![&group.keys, &added],
        (false, true) => vec![&new],
        (false, false) => vec![&group.keys],
    };
    eprintln!("change {number} of key group {}", group.id);
    eprintln!("  keys now    {}", desk.ring.names(&group.keys));
    eprintln!("  keys after  {}", desk.ring.names(&new));
    if !add {
        let after = Group {
            keys: new.clone(),
            ..group.clone()
        };
        after.warn_single();
        if !desk.ring.can_sign(&new) {
            eprintln!(
                "warning: after this change, this computer can no longer sign for group {}",
                group.id
            );
        }
    }
    let signatures = desk.sign_for(&statement, &sets)?;
    s.scoped(|scope| verify_change(scope, &group.id, number, &group.keys, &new, &signatures))?;
    s.renew(client).await?;
    group.start(&s).await?;
    s.writer
        .change_group(
            &s.ticket,
            &s.owner,
            &group.id,
            number,
            &group.keys,
            &new,
            &signatures,
        )
        .await?;
    println!(
        "group {} has these keys now: {}",
        group.id,
        desk.ring.names(&new)
    );
    eprintln!(
        "note: this changes series {} only. Do the same in each other series",
        s.series
    );
    if add {
        return Ok(());
    }
    let approvals = s.writer.approvals(&s.ticket, &s.owner).await?;
    let approvals: Vec<Approval> = approvals
        .into_iter()
        .filter(|a| a.group == group.id.as_str())
        .collect();
    offer_withdrawal(&s, desk, &approvals).await
}

fn pick(
    groups: &Groups,
    named: Option<&GroupId>,
    entry: &Entry,
    add: bool,
) -> anyhow::Result<Group> {
    let fits =
        |g: &&Group| g.keys.contains(&entry.key) != add && named.is_none_or(|id| g.id == *id);
    if let Some(id) = named {
        groups.get(id)?;
    }
    let fitting: Vec<&Group> = groups.known.iter().filter(fits).collect();
    match fitting.as_slice() {
        [one] => Ok((*one).clone()),
        [] if add => bail!(
            "no key group without {} on this computer. `triton secret put --protect` starts a group",
            entry.name
        ),
        [] => bail!("{} is in no key group that this computer knows", entry.name),
        _ => {
            bail!("several key groups fit. Name one with --group: `triton key group ls` shows them")
        }
    }
}

/// Lists the approvals of a group after a key left it, and withdraws those that the person names.
async fn offer_withdrawal(
    s: &Session,
    desk: &mut Desk,
    approvals: &[Approval],
) -> anyhow::Result<()> {
    if approvals.is_empty() {
        return Ok(());
    }
    let local = store::hosts(&store::root()?)?;
    eprintln!("these approvals of the group stay valid:");
    for a in approvals {
        match local.get(&a.host_data) {
            Some(id) => eprintln!("  {}  machine {id}", a.host_data),
            None => eprintln!("  {}  UNKNOWN on this computer", a.host_data),
        }
    }
    eprintln!("A machine without its approval cannot start again with its protected secrets.");
    let answer = desk
        .device
        .ask("Withdraw approvals: all, unknown or none? [none] ")?;
    let unknown = match answer.trim() {
        "all" => false,
        "unknown" => true,
        _ => return Ok(()),
    };
    for a in approvals {
        if unknown && local.contains_key(&a.host_data) {
            continue;
        }
        s.writer
            .withdraw(&s.ticket, &s.owner, a)
            .await
            .with_context(|| format!("withdraw the approval of {}", a.host_data))?;
        println!("withdrew {}", a.host_data);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::protect::book::GENESIS;
    use crate::kbs::write::double;
    use crate::machine::api::mock;

    #[tokio::test]
    async fn a_member_and_the_added_key_sign_a_change_and_a_lost_key_can_go() {
        let (api, _) = mock::serve("registry.ontriton.io").await;
        let (writer, _, faults) = double::faulty_writer().await;
        let base = writer.base().to_owned();
        let session = || Session {
            owner: mock::OWNER.into(),
            url: String::new(),
            series: double::SERIES.into(),
            genesis: hex::encode(GENESIS),
            ticket: double::ticket(mock::OWNER).into(),
            writer: crate::kbs::write::Writer::with_client(&base, reqwest::Client::new()),
            too_old: None,
        };
        let mut desk = Desk::software(&[1, 2]);
        let set = |names: &[usize]| {
            let keys = Desk::software(&[1, 2]).ring.entries;
            let keys: Vec<_> = names.iter().map(|i| keys[*i].key.to_string()).collect();
            KeySet::parse(&keys).unwrap()
        };
        let id = set(&[0]).group_id().to_string();
        let first = (0, set(&[0]));
        faults.book.lock().unwrap().groups.insert(id.clone(), first);
        let args = |name: &str| Change {
            name: name.into(),
            group: None,
            trust: TrustArgs {
                series: None,
                url: None,
                measurements: None,
            },
        };
        change(&api, session(), &mut desk, args("k2"), true)
            .await
            .unwrap();
        let now = || faults.book.lock().unwrap().groups[&id].clone();
        assert_eq!(now(), (1, set(&[0, 1])));
        // The first key is lost: this computer has its public line only.
        desk.ring.entries[0].handle = None;
        change(&api, session(), &mut desk, args("k1"), false)
            .await
            .unwrap();
        assert_eq!(now(), (2, set(&[1])));
    }
}
