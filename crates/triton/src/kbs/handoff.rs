//! `triton kbs handoff`: moves the identity and the stored data of a KBS to a VM in receive mode.
//! It relays the messages and checks every answer. It keeps no file: a repeated run reads where
//! the two VMs are and continues from there. `triton kbs void` ends a grant to a lost receiver.

mod peers;
pub mod void;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use triton_attest::handoff::chain::{Chain, Link, MAX_RECORDS};
use triton_attest::handoff::{Offer, Record, ReleaseTag, SuccessorEntry, check_succession};
use triton_attest::predecessors::Predecessors;
use triton_attest::{Report, Roots, Tcb, Vcek};

use self::peers::{
    AcceptRequest, Failure, GrantRequest, Granted, Listener, Offered, PIECE_LEN, Phase, Receives,
    Sends, SettleRequest, Status,
};
use super::establish::{self, Established, Ground, Net};
use super::release::{self, Loaded};
use super::verify::{Checked, Instance, Policy, TrustArgs};

/// The failed data calls in a row that end a run.
const TRIES: u32 = 10;

/// The waits of a run.
#[derive(Clone, Copy)]
struct Pace {
    /// Before another try.
    pause: Duration,
    /// For the new VM to start again and serve.
    new_vm: Duration,
}

const PACE: Pace = Pace {
    pause: Duration::from_secs(3),
    new_vm: Duration::from_secs(900),
};

const LONG_ABOUT: &str = "\
Move a KBS identity and its stored data to a VM in receive mode.

Without --grant the command runs every check, prints the plan and changes nothing.

With --grant it stops the writes of the sender, copies the data, hands the identity over, waits \
for the new VM and verifies it. Reads go on all the time. The writes of the sender stay stopped \
after the move.

Run the same command again after a failure. It continues where the two VMs are. Before the \
sender gave the grant, --abort lets its writes go on.";

#[derive(clap::Args)]
#[command(long_about = LONG_ABOUT)]
pub struct Args {
    #[command(flatten)]
    trust: TrustArgs,
    /// The handoff listener of the VM that serves the series. Its host opens it on 127.0.0.1
    /// alone, so give the local end of a tunnel to that host.
    #[arg(long, value_name = "ADDR:PORT")]
    sender: SocketAddr,
    /// The handoff listener of the VM that `triton-kbs-launch run --receive` started. Its host
    /// opens it on 127.0.0.1 alone too.
    #[arg(long, value_name = "ADDR:PORT", required_unless_present = "abort")]
    receiver: Option<SocketAddr>,
    /// The public address of the receiver, where the command verifies the new VM.
    #[arg(long, value_name = "ADDR:PORT", required_unless_present = "abort")]
    receiver_public: Option<SocketAddr>,
    /// Verify the sender at this public address in place of the DNS address of the series.
    #[arg(long, value_name = "ADDR:PORT")]
    public: Option<SocketAddr>,
    /// The approved successor entry. A move to another release needs it.
    #[arg(long, value_name = "FILE", requires = "approval")]
    entry: Option<PathBuf>,
    /// The approval of --entry, as `triton kbs entry approve` wrote it.
    #[arg(long, value_name = "FILE", requires = "entry")]
    approval: Option<PathBuf>,
    /// Move the identity. The grant of the sender cannot be taken back.
    #[arg(long)]
    grant: bool,
    /// Let the writes of a sender go on that gave no grant, and stop.
    #[arg(long, conflicts_with = "grant")]
    abort: bool,
}

/// The sender: the verified live KBS, as its fresh evidence and its leaf show it.
struct Sender<'a> {
    checked: &'a Checked,
    release: ReleaseTag,
    /// The hash of the handoff authority of its build.
    authority: String,
    /// The head of its chain, the parent of the next record.
    head: String,
    instance: Instance,
}

impl<'a> Sender<'a> {
    fn of(kbs: &'a Established, roots: &Roots) -> anyhow::Result<Self> {
        let live = kbs
            .checked
            .live
            .last()
            .context("the KBS has no live leaf")?;
        Ok(Self {
            release: ReleaseTag::parse(&kbs.checked.evidence_release)?,
            authority: live.handoff_authority.clone(),
            head: live.chain_head.clone(),
            instance: kbs.session.instance(roots)?,
            checked: &kbs.checked,
        })
    }
}

/// The receiver, as its report over the offer shows it.
#[derive(Debug)]
struct Receiver {
    offer: Offer,
    release: ReleaseTag,
    instance: Instance,
}

/// A raw report whose VCEK chains to `roots` and signs it, from a VMPL 0 guest without
/// HOST_DATA, that binds `report_data`.
fn attested(
    report: &[u8],
    vcek: &[u8],
    report_data: &[u8; 64],
    roots: &Roots,
) -> anyhow::Result<Instance> {
    let parsed = Report::from_bytes(report)?;
    let key = Vcek::from_der(vcek)?;
    let product = key.chain_to(roots)?;
    parsed.verify_signature(&key)?;
    parsed.check_matches_vcek(&key, product)?;
    parsed.policy().check_confidential()?;
    ensure!(
        parsed.vmpl() == 0 && parsed.host_data() == &[0; 32],
        "the report is not a VMPL 0 report with zero HOST_DATA"
    );
    ensure!(
        parsed.report_data() == report_data,
        "the report does not bind this message"
    );
    Instance::of(report, vcek, roots)
}

fn check_offer(
    offered: &Offered,
    sender: &Sender<'_>,
    nonce: &[u8; 32],
    roots: &Roots,
) -> anyhow::Result<Receiver> {
    let offer = Offer::from_canonical_json(&offered.offer)?;
    ensure!(
        offer.genesis_id == sender.checked.genesis_id && offer.nonce()? == *nonce,
        "the offer answers another request"
    );
    let instance = attested(&offered.report, &offered.vcek, &offer.report_data()?, roots)?;
    Ok(Receiver {
        release: ReleaseTag::parse(&offer.release)?,
        instance,
        offer,
    })
}

/// The approved entry and the verified files of its release.
struct Approved {
    approval: Vec<u8>,
    entry: SuccessorEntry,
    release: Loaded,
}

/// What the handoff does, after every check that a client can run.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// To another VM of the same build.
    SameBuild,
    /// To another release under an approved entry.
    Upgrade,
}

/// Checks that the sender will grant to this receiver and that the receiver will accept it.
fn check_route(
    sender: &Sender<'_>,
    receiver: &Receiver,
    approved: Option<&Approved>,
    ground: &Ground,
    floor: &dyn Fn(&Instance) -> Tcb,
) -> anyhow::Result<Route> {
    let (from, to) = (&sender.instance, &receiver.instance);
    ensure!(
        sender.checked.generation < MAX_RECORDS as u64,
        "the KBS is at generation {}, and a series takes no more handoffs after {MAX_RECORDS}",
        sender.checked.generation
    );
    let meets = |who: &str, vm: &Instance, min: &Tcb| {
        ensure!(
            vm.tcb.meets(min) && vm.committed.meets(min),
            "the {who} runs at TCB {}, committed {}, below the minimum {min}",
            vm.tcb,
            vm.committed
        );
        Ok(())
    };
    let Some(approved) = approved else {
        ensure!(
            receiver.release == sender.release
                && to.measurement == from.measurement
                && to.policy == from.policy,
            "the receiver runs {} with MEASUREMENT {} and the sender {} with {}: a move to \
             another build needs --entry and --approval",
            receiver.release,
            hex::encode(to.measurement),
            sender.release,
            hex::encode(from.measurement)
        );
        ensure!(
            receiver.offer.handoff_authority == sender.authority,
            "the receiver names another handoff authority than the sender"
        );
        meets("sender", from, &floor(from))?;
        meets("receiver", to, &floor(to))?;
        return Ok(Route::SameBuild);
    };
    let entry = &approved.entry;
    ensure!(
        entry.genesis_id == sender.checked.genesis_id,
        "the entry is for the identity {}, and this KBS is {}",
        entry.genesis_id,
        sender.checked.genesis_id
    );
    // The sender's build decides who approves its successor.
    let mut authority = None;
    for descriptor in &ground.authorities {
        if hex::encode(descriptor.hash()?) == sender.authority {
            authority = Some(descriptor);
        }
    }
    let key = authority
        .context("this triton build does not know the handoff authority of the sender")?
        .approval_key()?
        .context("the sender's build has no approval key, so it approves no successor")?;
    entry
        .verify_approval(&key.key()?, &approved.approval)
        .context("the approval of the entry")?;
    entry.check_measurements(&approved.release.measurements)?;
    check_succession(&sender.release, &entry.release, &sender.release)?;
    meets("sender", from, &floor(from))?;
    meets("receiver", to, &floor(to))?;
    ensure!(
        receiver.release == entry.release
            && to.measurement == entry.measurement
            && to.policy == entry.policy,
        "the receiver runs {} with MEASUREMENT {} and policy {}, and the entry names {} with {} \
         and {}",
        receiver.release,
        hex::encode(to.measurement),
        to.policy,
        entry.release,
        hex::encode(entry.measurement),
        entry.policy
    );
    let listed = Predecessors::listed(&approved.release.json)?.measurements();
    ensure!(
        listed.contains(&from.measurement),
        "{} does not list the MEASUREMENT of the sender's {} as a predecessor, so the receiver \
         refuses this sender",
        entry.release,
        sender.release
    );
    Ok(Route::Upgrade)
}

/// Checks that `record` is the next step of the verified sender.
fn check_next(record: &Record, sender: &Sender<'_>) -> anyhow::Result<()> {
    ensure!(
        record.from.chip_id == hex::encode(sender.instance.chip_id)
            && record.from.measurement == hex::encode(sender.instance.measurement)
            && record.from.release == sender.release.as_str()
            && record.genesis == sender.checked.genesis
            && record.parent == sender.head
            && Some(record.generation) == sender.checked.generation.checked_add(1),
        "the grant is not the next step of this KBS"
    );
    Ok(())
}

/// Checks the sender's grant: its report binds the record, and the record continues the chain
/// of the sender and names both VMs, the entry and the offer.
fn check_granted(
    granted: &Granted,
    entry: &[u8],
    sender: &Sender<'_>,
    receiver: &Receiver,
    roots: &Roots,
) -> anyhow::Result<Record> {
    let record = Record::from_canonical_json(&granted.record)?;
    let data = record.grant_report_data()?;
    let from = attested(&granted.report, &granted.vcek, &data, roots)?;
    let entry = match entry {
        [] => String::new(),
        json => hex::encode(SuccessorEntry::from_canonical_json(json)?.hash()?),
    };
    let to = &receiver.instance;
    check_next(&record, sender)?;
    ensure!(
        (from.chip_id, from.measurement) == (sender.instance.chip_id, sender.instance.measurement)
            && record.entry == entry,
        "the sender's report or the entry is not that of this handoff"
    );
    ensure!(
        record.to.chip_id == hex::encode(to.chip_id)
            && record.to.measurement == hex::encode(to.measurement)
            && record.to.release == receiver.release.as_str()
            && record.to.handoff_authority == receiver.offer.handoff_authority
            && record.to.hpke_pub == receiver.offer.hpke_pub
            && record.data == receiver.offer.data,
        "the grant names another receiver than the one that answers now"
    );
    Ok(record)
}

/// What the handoff does, for the operator to check.
fn plan(sender: &Sender<'_>, receiver: &Receiver, route: &Route, bytes: u64) -> String {
    let vm = |vm: &Instance, release: &ReleaseTag| {
        format!(
            "{release} on {} chip {}\n             MEASUREMENT {}\n             TCB {}\n",
            vm.product,
            hex::encode(vm.chip_id),
            hex::encode(vm.measurement),
            vm.tcb
        )
    };
    let c = sender.checked;
    format!(
        "series       {}, genesis {}\ngeneration   {} to {}\nsender       {}receiver     {}move         {}\nneeds        {} MiB free on the receiver\n",
        c.series,
        c.genesis,
        c.generation,
        c.generation.saturating_add(1),
        vm(&sender.instance, &sender.release),
        vm(&receiver.instance, &receiver.release),
        match route {
            Route::SameBuild => "to the same build",
            Route::Upgrade => "to another release under the approved entry",
        },
        bytes.div_ceil(1 << 20)
    )
}

/// What is left to do by hand once the new VM serves the identity.
fn next_steps(record: &Record) -> String {
    let n = record.generation;
    format!(
        "\nThe new VM serves the identity at generation {n}, on chip {}.\n\
         \n\
         1. Point the host name of the series at the new VM.\n\
         2. Wait for one lifetime of the DNS record, then run `triton kbs verify`. It must show\n\
         \x20  generation {n}. Until then a client may read old data from the sender.\n\
         3. Stop the sender, on chip {}, and delete its disk.\n\
         4. Set the minimum generation of the series to {n} in the trust document.\n",
        record.to.chip_id, record.from.chip_id
    )
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let sender = Listener::new(args.sender)?;
    if args.abort {
        let done = sender.abort().await;
        done.map_err(|why| why.at("the sender", "let its writes go on"))?;
        println!("The sender takes writes again.");
        return Ok(());
    }
    let (Some(receiver), Some(public)) = (args.receiver, args.receiver_public) else {
        bail!("pass --receiver and --receiver-public");
    };
    let dir = release::dir_or_default(args.trust.measurements.as_deref())?;
    let ground = Ground::compiled()?;
    let net = establish::Live::new(dir.clone(), args.public)?;
    let new = Public {
        trust: &args.trust,
        net: establish::Live::new(dir, Some(public))?,
        ground: &ground,
    };
    let receiver = Listener::new(receiver)?;
    let text = drive(&args, &net, &ground, &sender, &receiver, &new, PACE).await?;
    print!("{text}");
    Ok(())
}

/// The KBS at the public address of the receiver, verified as any client verifies it.
struct Served {
    generation: u64,
    chip_id: String,
    measurement: String,
    chain: Chain,
}

trait NewVm {
    async fn served(&self) -> anyhow::Result<Served>;
}

struct Public<'a, N> {
    trust: &'a TrustArgs,
    net: N,
    ground: &'a Ground,
}

impl<N: Net> NewVm for Public<'_, N> {
    async fn served(&self) -> anyhow::Result<Served> {
        let kbs = establish::run_session(self.trust, &self.net, self.ground, &mut |_| {}).await?;
        let live = kbs.session.instance(&self.ground.roots)?;
        Ok(Served {
            generation: kbs.checked.generation,
            chip_id: hex::encode(live.chip_id),
            measurement: hex::encode(live.measurement),
            chain: Chain::from_json(&kbs.session.handoffs)?,
        })
    }
}

/// Checks that the data of `source` fits on the disk of `target`. The pieces that the receiver
/// holds already count: it keeps them, or drops them for the first piece of another snapshot.
fn check_room(source: &Status, target: &Status) -> anyhow::Result<()> {
    let held = target.pieces.saturating_mul(PIECE_LEN as u64);
    let need = source.bytes.saturating_sub(held);
    ensure!(
        target.bytes >= need,
        "the disk of the receiver has {} free bytes, and the data needs {need}",
        target.bytes
    );
    Ok(())
}

/// Refuses a receiver that its host started for another series, before any write stops. The label
/// is a guard against mistakes only: the receiver checks it again before it takes the identity.
fn check_label(sender: &Sender<'_>, target: &Status) -> anyhow::Result<()> {
    let series = &sender.checked.series;
    ensure!(
        target.series.is_empty() || target.series == *series,
        "the receiver has the series label {:?}, and the sender serves series {series:?}. Start \
         the receiver again on the same disk with --series {series}",
        target.series
    );
    Ok(())
}

/// The checks of one move, which every step of a run shares.
struct Move<'a, S, R> {
    sender: Sender<'a>,
    entry: Vec<u8>,
    approval: Vec<u8>,
    approved: Option<Approved>,
    policy: Policy<'a>,
    ground: &'a Ground,
    from: &'a S,
    to: &'a R,
    pace: Pace,
}

impl<S: Sends, R: Receives> Move<'_, S, R> {
    /// The receiver's offer over the data that it holds, checked, and the route to it.
    async fn receiver(&self) -> anyhow::Result<(Offered, Receiver, Route)> {
        let nonce = self.from.nonce().await;
        let nonce = nonce.map_err(|why| why.at("the sender", "give a nonce"))?;
        let mut busy = 0;
        let offered = loop {
            match self.to.offer(&self.sender.checked.genesis_id, &nonce).await {
                Err(Failure::Refused(429)) if busy < TRIES => busy += 1,
                other => break other.map_err(|why| why.at("the receiver", "make an offer"))?,
            }
            tokio::time::sleep(self.pace.pause).await;
        };
        let receiver = check_offer(&offered, &self.sender, &nonce, &self.ground.roots)
            .context("the receiver's offer")?;
        let floor = |vm: &Instance| self.policy.min_for(vm.product, vm.cpu);
        let route = check_route(
            &self.sender,
            &receiver,
            self.approved.as_ref(),
            self.ground,
            &floor,
        )?;
        Ok((offered, receiver, route))
    }

    /// Stops the writes and copies every piece that the receiver does not hold yet.
    async fn copy(&self) -> anyhow::Result<()> {
        let frozen = self.from.freeze().await;
        frozen.map_err(|why| why.at("the sender", "stop its writes"))?;
        let source = self.from.status().await;
        let source = source.map_err(|why| why.at("the sender", "give its status"))?;
        ensure!(
            source.phase == Phase::Frozen,
            "the sender takes writes again"
        );
        eprintln!("triton: the sender takes no write now");
        // The data may have grown until the writes stopped.
        let target = self.to.status().await;
        check_room(
            &source,
            &target.map_err(|why| why.at("the receiver", "give its status"))?,
        )?;
        let mut failed = 0;
        let mut next = self.position(&source).await;
        loop {
            let step = match &next {
                Ok(at) if *at == source.pieces => return Ok(()),
                Ok(at) => self.relay(&source.snapshot, *at).await,
                Err(_) => Ok(0),
            };
            if let (Ok(at), Ok(done)) = (&next, &step)
                && *done > 0
            {
                failed = 0;
                next = Ok(at + done);
                continue;
            }
            failed += 1;
            let why = next.err().or(step.err());
            let why = why.unwrap_or_else(|| anyhow::anyhow!("the sender gave no data"));
            if failed == TRIES {
                return Err(why.context("copy the data"));
            }
            tokio::time::sleep(self.pace.pause).await;
            // A sender that started again takes writes, and its next snapshot is another one.
            if let Ok(now) = self.from.status().await {
                ensure!(
                    now.phase == Phase::Frozen && now.snapshot == source.snapshot,
                    "the sender started again and takes writes"
                );
            }
            next = self.position(&source).await;
        }
    }

    /// The first piece that the receiver needs.
    async fn position(&self, source: &Status) -> anyhow::Result<u64> {
        let status = self.to.status().await;
        let status = status.map_err(|why| why.at("the receiver", "give its status"))?;
        Ok(match status.snapshot == source.snapshot {
            true => status.pieces,
            false => 0,
        })
    }

    /// Moves one call of pieces. Returns their number.
    async fn relay(&self, snapshot: &str, from: u64) -> anyhow::Result<u64> {
        let data = self.from.data(snapshot, from).await;
        let data = data.map_err(|why| why.at("the sender", "give its data"))?;
        let count = data.len().div_ceil(PIECE_LEN) as u64;
        let taken = self.to.take(snapshot, from, data).await;
        taken.map_err(|why| why.at("the receiver", "take the data"))?;
        Ok(count)
    }

    /// Gets the grant for the data that the receiver holds. A sender that gave its grant repeats
    /// it to the same receiver.
    async fn grant(&self) -> anyhow::Result<(Record, Granted)> {
        let (offered, receiver, _) = self.receiver().await?;
        let request = GrantRequest {
            offered,
            entry: self.entry.clone(),
            approval: self.approval.clone(),
        };
        let granted = self.from.grant(&request).await;
        let granted = granted.map_err(|why| why.at("the sender", "give the grant"))?;
        let roots = &self.ground.roots;
        let record = check_granted(&granted, &self.entry, &self.sender, &receiver, roots)
            .context("the sender's grant")?;
        Ok((record, granted))
    }

    /// Gives a checked grant to the receiver.
    async fn accept(&self, (record, granted): (Record, Granted)) -> anyhow::Result<Record> {
        let request = AcceptRequest {
            granted,
            entry: self.entry.clone(),
            approval: self.approval.clone(),
        };
        match self.to.accept(&request).await {
            // The receiver may hold the identity now. Only the new VM can show it.
            Ok(()) | Err(Failure::Unknown(_)) => Ok(record),
            Err(why) => Err(why
                .at("the receiver", "accept the grant")
                .context("the sender gave its grant, and it repeats the grant to this receiver")),
        }
    }
}

/// Finds the handoff of `record` in the verified chain of the new VM.
async fn link_of(new: &impl NewVm, record: &Record) -> anyhow::Result<Link> {
    let kbs = new.served().await?;
    let json = record.canonical_json()?;
    let link = kbs.chain.records.into_iter().find(|l| l.record == json);
    let link =
        link.context("the KBS at --receiver-public does not have this handoff in its chain")?;
    ensure!(
        kbs.generation > record.generation
            || kbs.chip_id == record.to.chip_id && kbs.measurement == record.to.measurement,
        "the KBS at --receiver-public is another VM than the receiver"
    );
    Ok(link)
}

/// Waits until the new VM serves the identity.
async fn wait_for(
    new: &impl NewVm,
    to: &impl Receives,
    record: &Record,
    pace: Pace,
) -> anyhow::Result<Link> {
    let started = Instant::now();
    loop {
        let why = match link_of(new, record).await {
            Ok(link) => return Ok(link),
            Err(e) => e,
        };
        ensure!(
            !matches!(to.status().await, Ok(s) if s.phase == Phase::Receiving),
            "the receiver did not take the identity, and its console names the reason. The \
             sender repeats its grant to this receiver: run the command again"
        );
        if started.elapsed() >= pace.new_vm {
            return Err(why.context(
                "the sender gave its grant, and no new VM serves the identity. Start the \
                     receiver on its disk and run the command again. If its disk is lost for \
                     good, see `triton kbs void`",
            ));
        }
        tokio::time::sleep(pace.pause).await;
    }
}

/// The entry and its approval from the flags.
async fn approved(
    args: &Args,
    net: &impl Net,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, Option<Approved>)> {
    let (Some(entry), Some(approval)) = (&args.entry, &args.approval) else {
        return Ok(Default::default());
    };
    let read = |p: &Path| std::fs::read(p).with_context(|| format!("read {}", p.display()));
    let (entry, approval) = (read(entry)?, read(approval)?);
    let parsed = SuccessorEntry::from_canonical_json(&entry).context("the entry")?;
    let only: Vec<&str> = args.trust.releases.iter().map(String::as_str).collect();
    ensure!(
        only.iter().all(|tag| tag.is_empty()) || only.contains(&parsed.release.as_str()),
        "the entry names the release {}, and --release accepts only {}",
        parsed.release,
        only.join(", ")
    );
    let release = net.release(parsed.release.as_str()).await?;
    let approved = Approved {
        approval: approval.clone(),
        entry: parsed,
        release,
    };
    Ok((entry, approval, Some(approved)))
}

/// Runs one handoff as far as the flags allow. Returns what the operator reads.
async fn drive(
    args: &Args,
    net: &impl Net,
    ground: &Ground,
    from: &impl Sends,
    to: &impl Receives,
    new: &impl NewVm,
    pace: Pace,
) -> anyhow::Result<String> {
    let kbs = establish::run_session(&args.trust, net, ground, &mut |_| {})
        .await
        .context("verify the sender")?;
    let sender = Sender::of(&kbs, &ground.roots)?;
    let source = from.status().await;
    let source = source.map_err(|why| why.at("the sender", "give its status"))?;
    let (entry, approval, approved) = approved(args, net).await?;
    let step = Move {
        sender,
        entry,
        approval,
        approved,
        policy: Policy {
            releases: &kbs.releases,
            floor: ground.floor,
            signed: &kbs.minimums,
            checkpoint: kbs.checkpoint.as_ref(),
        },
        ground,
        from,
        to,
        pace,
    };
    let mut out = String::new();
    let record = match source.phase {
        Phase::Receiving => bail!("the VM at --sender waits for a handoff and holds no identity"),
        Phase::Serving | Phase::Frozen => {
            let target = to.status().await;
            let target = target.map_err(|why| why.at("the receiver", "give its status"))?;
            ensure!(
                target.phase == Phase::Receiving,
                "the VM at --receiver holds an identity: a handoff needs a blank disk"
            );
            check_label(&step.sender, &target)?;
            let (_, receiver, route) = step.receiver().await?;
            out = plan(&step.sender, &receiver, &route, source.bytes);
            check_room(&source, &target)?;
            if !args.grant {
                out.push_str(
                    "\nEvery check passed and nothing changed. To move the identity, run the \
                     command again with --grant.\nThe sender takes no write from then on.\n",
                );
                return Ok(out);
            }
            let started = Instant::now();
            let moved = async {
                step.copy().await?;
                let copied = started.elapsed();
                Ok::<_, anyhow::Error>((step.grant().await?, copied))
            };
            let (granted, copied) = moved.await.context(
                "The writes of the sender may stay stopped. Run the same command again, or run \
                 it with --abort to let them go on",
            )?;
            out.push_str(&format!("copied       in {:.1} s\n", copied.as_secs_f64()));
            step.accept(granted).await?
        }
        Phase::Granted | Phase::Accepted => {
            let record = Record::from_canonical_json(&source.record)?;
            check_next(&record, &step.sender).context(
                "the saved grant of the sender. If the name of the series leads to the new VM \
                 already, pass --public with the address of the sender",
            )?;
            let target = to.status().await.ok();
            let target = target.filter(|target| target.phase == Phase::Receiving);
            if let Some(target) = &target {
                check_label(&step.sender, target)?;
            }
            let waits = target.is_some();
            out.push_str(&format!(
                "The sender gave its grant to chip {}, for generation {}.\n",
                record.to.chip_id, record.generation
            ));
            if !args.grant {
                out.push_str(match waits {
                    true => "The receiver waits for it. ",
                    false => "The receiver waits for no grant. ",
                });
                out.push_str("Nothing changed. Run the command with --grant to continue.\n");
                return Ok(out);
            }
            match waits {
                true => step.accept(step.grant().await?).await?,
                false => record,
            }
        }
    };
    let link = wait_for(new, to, &record, pace).await?;
    if source.phase != Phase::Accepted {
        let proof = SettleRequest {
            report: link.accept_report,
            vcek: link.accept_vcek,
        };
        let settled = from.settle(&proof).await;
        settled.map_err(|why| {
            why.at("the sender", "take the proof of the new VM")
                .context("the new VM serves the identity. Run the command again")
        })?;
    }
    out.push_str(&next_steps(&record));
    Ok(out)
}
#[cfg(all(test, target_os = "linux"))]
mod live;

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p384::ecdsa::signature::Signer as _;
    use triton_attest::handoff::{RecordFrom, RecordTo};
    use triton_attest::release::Measurements;
    use triton_attest::{GuestPolicy, Product, testing};

    use super::*;
    use crate::kbs::establish::tests::{
        At, Fake, LOW, LiveKbs, approval, ground, live_ground, series_a,
    };

    const SENDER: [u8; 48] = [0x11; 48];
    const NEXT: [u8; 48] = [0x22; 48];
    const V1: &str = "kbs-v0.1.0";
    const V2: &str = "kbs-v0.2.0";
    /// The pieces of the data: more than one call moves, and a short last piece.
    const PIECES: u64 = 5;
    const PER_CALL: u64 = 2;

    fn report(report_data: [u8; 64], measurement: [u8; 48]) -> Vec<u8> {
        testing::signed_report(&testing::ReportFields {
            report_data,
            measurement,
            ..Default::default()
        })
    }

    fn lost() -> Failure {
        Failure::Unknown(anyhow::anyhow!("the connection broke"))
    }

    /// What happens to the next call of a step.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Break {
        /// The peer never acts on it.
        Before,
        /// The peer acts, and its answer is lost.
        After,
        Refuse,
    }

    /// Both VMs of a move. They follow the phases of the real ones. A step fails as `broken` says.
    struct Pair {
        genesis: String,
        release: String,
        measurement: [u8; 48],
        /// The chain head and the generation of the sender.
        head: String,
        generation: u64,
        authority: String,
        /// The sender: its phase, its boot and its grant.
        phase: Cell<Phase>,
        boot: Cell<u8>,
        granted: RefCell<Option<Granted>>,
        /// The receiver: its key, the snapshot and the pieces that it holds, and its link after
        /// it accepted.
        key: Cell<u8>,
        held: RefCell<(String, Vec<u8>)>,
        link: RefCell<Option<Link>>,
        free: Cell<u64>,
        /// The label that the host passed to the receiver.
        label: Cell<&'static str>,
        /// The data grows by this much until the writes stop.
        grows: Cell<u64>,
        /// The new VM answers at its public address.
        up: Cell<bool>,
        /// The receiver restarts without the identity after an accept.
        forgets: Cell<bool>,
        edit: Cell<fn(&mut Record)>,
        edit_offer: Cell<fn(&mut Offer)>,
        broken: RefCell<Vec<(&'static str, Break)>>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl Pair {
        fn piece(boot: u8, index: u64) -> Vec<u8> {
            let len = if index + 1 == PIECES { 100 } else { PIECE_LEN };
            vec![boot ^ index as u8; len]
        }

        fn snapshot(&self) -> String {
            hex::encode([self.boot.get(); 16])
        }

        fn all(&self) -> Vec<u8> {
            (0..PIECES)
                .flat_map(|i| Self::piece(self.boot.get(), i))
                .collect()
        }

        /// Notes the call and runs `act` as the planned failure of `step` allows.
        fn step<T>(
            &self,
            step: &'static str,
            act: impl FnOnce() -> Result<T, Failure>,
        ) -> Result<T, Failure> {
            self.calls.borrow_mut().push(step);
            let mut broken = self.broken.borrow_mut();
            let at = broken.iter().position(|(name, _)| *name == step);
            let why = at.map(|at| broken.remove(at).1);
            drop(broken);
            match why {
                Some(Break::Before) => Err(lost()),
                Some(Break::Refuse) => Err(Failure::Refused(403)),
                Some(Break::After) => act().and(Err(lost())),
                None => act(),
            }
        }

        fn room(&self) -> u64 {
            2 * self.all().len() as u64
        }

        fn digest(data: &[u8]) -> String {
            use sha2::Digest as _;
            hex::encode(sha2::Sha384::digest(data))
        }

        fn count(&self, step: &str) -> usize {
            self.calls.borrow().iter().filter(|c| **c == step).count()
        }
    }

    struct From<'a>(&'a Pair);
    struct To<'a>(&'a Pair);

    impl Sends for From<'_> {
        async fn status(&self) -> Result<Status, Failure> {
            let phase = self.0.phase.get();
            let frozen = phase == Phase::Frozen;
            let granted = self.0.granted.borrow();
            Ok(Status {
                phase,
                snapshot: if frozen {
                    self.0.snapshot()
                } else {
                    "00".repeat(16)
                },
                pieces: if frozen { PIECES } else { 0 },
                bytes: self.0.room() + if frozen { self.0.grows.get() } else { 0 },
                record: granted
                    .as_ref()
                    .map(|g| g.record.clone())
                    .unwrap_or_default(),
                series: String::new(),
            })
        }

        async fn freeze(&self) -> Result<(), Failure> {
            self.0.step("freeze", || {
                self.0.phase.set(Phase::Frozen);
                Ok(())
            })
        }

        async fn abort(&self) -> Result<(), Failure> {
            unreachable!("only the flag aborts")
        }

        async fn data(&self, snapshot: &str, from: u64) -> Result<Vec<u8>, Failure> {
            self.0.step("data", || {
                if self.0.phase.get() != Phase::Frozen || snapshot != self.0.snapshot() {
                    return Err(Failure::Refused(403));
                }
                let call = from..PIECES.min(from + PER_CALL);
                Ok(call
                    .flat_map(|i| Pair::piece(self.0.boot.get(), i))
                    .collect())
            })
        }

        async fn nonce(&self) -> Result<[u8; 32], Failure> {
            Ok([7; 32])
        }

        async fn grant(&self, request: &GrantRequest) -> Result<Granted, Failure> {
            self.0.step("grant", || {
                let offer = Offer::from_canonical_json(&request.offered.offer).unwrap();
                if let Some(granted) = &*self.0.granted.borrow() {
                    let record = Record::from_canonical_json(&granted.record).unwrap();
                    return match record.to.hpke_pub == offer.hpke_pub {
                        true => Ok(granted.clone()),
                        false => Err(Failure::Refused(403)),
                    };
                }
                if self.0.phase.get() != Phase::Frozen || offer.data != Pair::digest(&self.0.all())
                {
                    return Err(Failure::Refused(403));
                }
                let chip = hex::encode(testing::chip_id());
                let mut record = Record {
                    ca_epoch: 0,
                    data: offer.data,
                    entry: String::new(),
                    from: RecordFrom {
                        chip_id: chip.clone(),
                        measurement: hex::encode(self.0.measurement),
                        release: self.0.release.clone(),
                    },
                    generation: self.0.generation + 1,
                    genesis: self.0.genesis.clone(),
                    grants: 1,
                    parent: self.0.head.clone(),
                    to: RecordTo {
                        chip_id: chip,
                        handoff_authority: offer.handoff_authority,
                        hpke_pub: offer.hpke_pub,
                        measurement: hex::encode(self.0.measurement),
                        release: self.0.release.clone(),
                    },
                    v: triton_attest::handoff::VERSION,
                };
                self.0.edit.get()(&mut record);
                let granted = Granted {
                    record: record.canonical_json().unwrap(),
                    report: report(record.grant_report_data().unwrap(), self.0.measurement),
                    vcek: testing::VCEK_DER.to_vec(),
                    sealed: vec![9; 40],
                };
                self.0.granted.replace(Some(granted.clone()));
                self.0.phase.set(Phase::Granted);
                Ok(granted)
            })
        }

        async fn settle(&self, request: &SettleRequest) -> Result<(), Failure> {
            self.0.step("settle", || {
                assert_eq!(self.0.phase.get(), Phase::Granted);
                let link = self.0.link.borrow();
                assert_eq!(request.report, link.as_ref().unwrap().accept_report);
                self.0.phase.set(Phase::Accepted);
                Ok(())
            })
        }
    }

    impl Receives for To<'_> {
        async fn status(&self) -> Result<Status, Failure> {
            if self.0.link.borrow().is_some() {
                return Err(Failure::Refused(403));
            }
            let held = self.0.held.borrow();
            Ok(Status {
                phase: Phase::Receiving,
                snapshot: held.0.clone(),
                pieces: held.1.len().div_ceil(PIECE_LEN) as u64,
                bytes: self.0.free.get(),
                record: Vec::new(),
                series: self.0.label.get().to_owned(),
            })
        }

        async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Result<(), Failure> {
            self.0.step("take", || {
                let mut held = self.0.held.borrow_mut();
                if held.0 != snapshot {
                    *held = (snapshot.to_owned(), Vec::new());
                }
                if held.1.len() as u64 != from * PIECE_LEN as u64 {
                    return Err(Failure::Refused(403));
                }
                held.1.extend(pieces);
                Ok(())
            })
        }

        async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure> {
            self.0.step("offer", || {
                let mut offer = Offer {
                    data: Pair::digest(&self.0.held.borrow().1),
                    genesis_id: genesis_id.to_owned(),
                    handoff_authority: self.0.authority.clone(),
                    hpke_pub: URL_SAFE_NO_PAD.encode([self.0.key.get(); 6]),
                    nonce: hex::encode(nonce),
                    release: self.0.release.clone(),
                    v: triton_attest::handoff::VERSION,
                };
                self.0.edit_offer.get()(&mut offer);
                Ok(Offered {
                    offer: offer.canonical_json().unwrap(),
                    report: report(offer.report_data().unwrap(), self.0.measurement),
                    vcek: testing::VCEK_DER.to_vec(),
                })
            })
        }

        async fn accept(&self, request: &AcceptRequest) -> Result<(), Failure> {
            self.0.step("accept", || {
                if self.0.forgets.take() {
                    return Err(lost());
                }
                let granted = &request.granted;
                let record = Record::from_canonical_json(&granted.record).unwrap();
                self.0.link.replace(Some(Link {
                    accept_report: report(record.accept_report_data().unwrap(), self.0.measurement),
                    accept_vcek: testing::VCEK_DER.to_vec(),
                    approval: Vec::new(),
                    entry: Vec::new(),
                    record: granted.record.clone(),
                    report: granted.report.clone(),
                    vcek: granted.vcek.clone(),
                }));
                Ok(())
            })
        }
    }

    impl NewVm for To<'_> {
        async fn served(&self) -> anyhow::Result<Served> {
            let link = self.0.link.borrow().clone().filter(|_| self.0.up.get());
            let link = link.context("connection refused")?;
            Ok(Served {
                generation: self.0.generation + 1,
                chip_id: hex::encode(testing::chip_id()),
                measurement: hex::encode(self.0.measurement),
                chain: Chain {
                    genesis: [0; 64],
                    records: vec![link],
                },
            })
        }
    }

    struct Bench {
        _dir: tempfile::TempDir,
        ground: Ground,
        net: Fake,
        pair: Pair,
    }

    fn args(grant: bool) -> Args {
        let at = "127.0.0.1:1".parse().unwrap();
        Args {
            trust: series_a(),
            sender: at,
            receiver: Some(at),
            receiver_public: Some(at),
            public: None,
            entry: None,
            approval: None,
            grant,
            abort: false,
        }
    }

    impl Bench {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ground = ground(dir.path());
            Self::of(dir, ground, Fake::fixture()).await
        }

        async fn of(dir: tempfile::TempDir, ground: Ground, net: Fake) -> Self {
            let kbs = establish::run_session(&series_a(), &net, &ground, &mut |_| {})
                .await
                .unwrap();
            let live = &kbs.checked.live[0];
            let pair = Pair {
                genesis: kbs.checked.genesis.clone(),
                release: live.release.clone(),
                measurement: hex::decode(&live.measurement).unwrap().try_into().unwrap(),
                head: live.chain_head.clone(),
                generation: live.generation,
                authority: live.handoff_authority.clone(),
                phase: Cell::new(Phase::Serving),
                boot: Cell::new(1),
                granted: RefCell::default(),
                key: Cell::new(1),
                held: RefCell::new(("00".repeat(16), Vec::new())),
                link: RefCell::default(),
                free: Cell::new(1 << 30),
                label: Cell::new("a"),
                grows: Cell::new(0),
                up: Cell::new(true),
                forgets: Cell::new(false),
                edit: Cell::new(|_| {}),
                edit_offer: Cell::new(|_| {}),
                broken: RefCell::default(),
                calls: RefCell::default(),
            };
            Self {
                _dir: dir,
                ground,
                net,
                pair,
            }
        }

        async fn run_with(&self, args: &Args) -> anyhow::Result<String> {
            let pace = Pace {
                pause: Duration::from_millis(1),
                new_vm: Duration::from_millis(30),
            };
            let (from, to) = (From(&self.pair), To(&self.pair));
            drive(args, &self.net, &self.ground, &from, &to, &to, pace).await
        }

        async fn run(&self, grant: bool) -> anyhow::Result<String> {
            self.run_with(&args(grant)).await
        }

        async fn fails(&self, grant: bool, want: &str) {
            let e = format!("{:#}", self.run(grant).await.unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
        }

        /// The move is complete, with one grant and every byte of the data.
        fn moved(&self, text: &str) {
            assert_eq!(self.pair.phase.get(), Phase::Accepted);
            let generation = self.pair.generation + 1;
            let serves = format!("serves the identity at generation {generation}");
            assert!(text.contains(&serves), "{text}");
            assert!(self.pair.link.borrow().is_some());
            assert!(self.pair.held.borrow().1 == self.pair.all());
        }
    }

    #[tokio::test]
    async fn without_the_grant_flag_nothing_changes_at_any_point() {
        let bench = Bench::new().await;
        let text = bench.run(false).await.unwrap();
        assert!(text.contains("generation   0 to 1"), "{text}");
        assert!(text.contains("nothing changed"), "{text}");
        assert_eq!(*bench.pair.calls.borrow(), ["offer"]);
        // The sender gave its grant, and the receiver still waits for it.
        bench
            .pair
            .broken
            .borrow_mut()
            .push(("accept", Break::Refuse));
        bench.fails(true, "accept the grant").await;
        let before = bench.pair.calls.borrow().len();
        let text = bench.run(false).await.unwrap();
        assert!(
            text.contains("The receiver waits for it. Nothing changed"),
            "{text}"
        );
        assert_eq!(bench.pair.calls.borrow().len(), before);
        assert!(bench.pair.link.borrow().is_none());
        // The receiver took it, and the sender has no proof yet.
        bench.pair.up.set(false);
        bench.fails(true, "no new VM serves").await;
        bench.pair.up.set(true);
        let text = bench.run(false).await.unwrap();
        assert!(
            text.contains("waits for no grant. Nothing changed"),
            "{text}"
        );
        assert_eq!(bench.pair.phase.get(), Phase::Granted);
        assert_eq!(bench.pair.count("settle"), 0);
    }

    #[tokio::test]
    async fn a_move_ends_at_a_verified_new_vm_and_a_second_run_only_repeats_the_steps() {
        let bench = Bench::new().await;
        let text = bench.run(true).await.unwrap();
        bench.moved(&text);
        let steps = [
            "offer", "freeze", "data", "take", "data", "take", "data", "take", "offer", "grant",
            "accept", "settle",
        ];
        assert_eq!(*bench.pair.calls.borrow(), steps);
        for want in ["Point the host name", "Stop the sender", "minimum"] {
            assert!(text.contains(want), "{want}: {text}");
        }
        let again = bench.run(true).await.unwrap();
        bench.moved(&again);
        assert_eq!(*bench.pair.calls.borrow(), steps);
    }

    #[tokio::test]
    async fn a_series_with_old_history_moves_under_its_checkpoint() {
        let old = [At::Genesis, At::Sender(1), At::Receiver(1)];
        let kbs = LiveKbs::new(1, |at| old.contains(&at).then_some(LOW));
        kbs.net.serve(&kbs.signed(Some(1)));
        let dir = tempfile::tempdir().unwrap();
        let ground = live_ground(dir.path());
        let bench = Bench::of(dir, ground, kbs.net).await;
        let text = bench.run(true).await.unwrap();
        assert!(text.contains("generation   1 to 2"), "{text}");
        bench.moved(&text);
    }

    /// Each step breaks once, before or after the peer acted. A run that fails is repeated.
    #[tokio::test]
    async fn a_repeated_run_finishes_the_move_after_any_lost_message() {
        for step in [
            "offer", "freeze", "data", "take", "grant", "accept", "settle",
        ] {
            for how in [Break::Before, Break::After] {
                let bench = Bench::new().await;
                bench.pair.broken.borrow_mut().push((step, how));
                let mut text = bench.run(true).await;
                if let Err(e) = &text {
                    // Only a failure while the writes are stopped and before the grant names it.
                    let named = format!("{e:#}").contains("--abort");
                    let stopped = matches!(step, "freeze" | "grant");
                    assert_eq!(named, stopped, "{step} {how:?}: {e:#}");
                    text = bench.run(true).await;
                }
                bench.moved(&text.unwrap_or_else(|e| panic!("{step} {how:?}: {e:#}")));
                assert!(bench.pair.broken.borrow().is_empty());
                let taken = bench.pair.count("take");
                assert!(taken <= 4, "{step} {how:?}: {taken} calls moved the data");
            }
        }
    }

    /// The receiver holds the identity, and the command ends before it knows. The chain of the
    /// new VM has the proof for the sender.
    #[tokio::test]
    async fn a_repeated_run_finds_the_new_vm_through_its_chain() {
        let bench = Bench::new().await;
        bench
            .pair
            .broken
            .borrow_mut()
            .push(("accept", Break::After));
        bench.pair.up.set(false);
        bench.fails(true, "no new VM serves the identity").await;
        assert_eq!(bench.pair.phase.get(), Phase::Granted);
        bench.pair.up.set(true);
        let text = bench.run(true).await.unwrap();
        bench.moved(&text);
        assert_eq!(bench.pair.count("grant"), 1);
        assert_eq!(bench.pair.count("accept"), 1);
    }

    #[tokio::test]
    async fn a_receiver_that_lost_the_accept_gets_the_same_grant_again() {
        let bench = Bench::new().await;
        bench.pair.forgets.set(true);
        bench.fails(true, "did not take the identity").await;
        let first = bench.pair.granted.borrow().clone().unwrap().record;
        let text = bench.run(true).await.unwrap();
        bench.moved(&text);
        assert_eq!(bench.pair.link.borrow().as_ref().unwrap().record, first);
        assert_eq!(bench.pair.count("grant"), 2);
    }

    #[tokio::test]
    async fn a_receiver_with_the_label_of_another_series_stops_no_write() {
        let bench = Bench::new().await;
        bench.pair.label.set("b");
        for grant in [false, true] {
            bench.fails(grant, "with --series a").await;
        }
        assert!(bench.pair.calls.borrow().is_empty());
        assert_eq!(bench.pair.phase.get(), Phase::Serving);

        // A receiver that started without a label gets the grant, then starts with a wrong one.
        bench.pair.label.set("");
        let refused = ("accept", Break::Refuse);
        bench.pair.broken.borrow_mut().push(refused);
        bench.fails(true, "accept the grant").await;
        bench.pair.label.set("b");
        for grant in [false, true] {
            bench.fails(grant, "with --series a").await;
        }
        assert_eq!(bench.pair.count("accept"), 1);
        bench.pair.label.set("a");
        let text = bench.run(true).await.unwrap();
        bench.moved(&text);
    }

    #[tokio::test]
    async fn a_grant_stays_with_its_receiver() {
        let bench = Bench::new().await;
        bench.pair.forgets.set(true);
        bench.fails(true, "did not take the identity").await;
        bench.pair.key.set(2);
        bench.fails(true, "refused to give the grant").await;
        assert!(bench.pair.link.borrow().is_none());
    }

    #[tokio::test]
    async fn a_sender_that_starts_again_sends_all_of_its_new_data() {
        let bench = Bench::new().await;
        let refused = std::iter::repeat_n(("take", Break::Refuse), 1 + TRIES as usize);
        bench.pair.broken.borrow_mut().extend(refused);
        bench.fails(true, "copy the data").await;
        bench.pair.broken.borrow_mut().clear();
        // Every piece arrived, then the sender starts again.
        *bench.pair.held.borrow_mut() = (bench.pair.snapshot(), bench.pair.all());
        bench.pair.boot.set(2);
        bench.pair.phase.set(Phase::Serving);
        let text = bench.run(true).await.unwrap();
        bench.moved(&text);
    }

    #[tokio::test]
    async fn a_move_needs_room_for_the_frozen_data_and_a_blank_receiver() {
        let bench = Bench::new().await;
        let need = bench.pair.room();
        bench.pair.free.set(need - 1);
        bench.fails(true, "free bytes").await;
        assert_eq!(bench.pair.phase.get(), Phase::Serving);
        bench.pair.free.set(need);
        bench.pair.grows.set(1);
        bench.fails(true, "free bytes").await;
        assert_eq!(bench.pair.count("data"), 0);
        bench.pair.grows.set(0);
        // The pieces that a stopped run left count.
        bench
            .pair
            .broken
            .borrow_mut()
            .push(("grant", Break::Before));
        bench.fails(true, "--abort").await;
        bench
            .pair
            .free
            .set(need - 4 * PIECE_LEN as u64 - PIECE_LEN as u64);
        bench.run(true).await.unwrap();
        bench.pair.phase.set(Phase::Serving);
        bench
            .fails(true, "the receiver refused to give its status")
            .await;
    }

    #[tokio::test]
    async fn the_receiver_answers_this_request_and_holds_no_identity() {
        let edits: [fn(&mut Offer); 2] = [
            |o| o.genesis_id = "ab".repeat(16),
            |o| o.nonce = "ab".repeat(32),
        ];
        for edit in edits {
            let bench = Bench::new().await;
            bench.pair.edit_offer.set(edit);
            bench.fails(true, "the offer answers another request").await;
            assert_eq!(bench.pair.phase.get(), Phase::Serving);
        }
        /// A sender at the address of the receiver.
        struct Holder<'a>(&'a Pair);
        impl Receives for Holder<'_> {
            async fn status(&self) -> Result<Status, Failure> {
                Sends::status(&From(self.0)).await
            }
            async fn take(&self, _: &str, _: u64, _: Vec<u8>) -> Result<(), Failure> {
                unreachable!("it holds an identity")
            }
            async fn offer(&self, _: &str, _: &[u8; 32]) -> Result<Offered, Failure> {
                unreachable!("it holds an identity")
            }
            async fn accept(&self, _: &AcceptRequest) -> Result<(), Failure> {
                unreachable!("it holds an identity")
            }
        }
        let bench = Bench::new().await;
        let (from, to, new) = (From(&bench.pair), Holder(&bench.pair), To(&bench.pair));
        let args = args(true);
        let done = drive(&args, &bench.net, &bench.ground, &from, &to, &new, PACE).await;
        assert!(format!("{:#}", done.unwrap_err()).contains("holds an identity"));
    }

    #[tokio::test]
    async fn a_grant_for_another_step_never_reaches_the_receiver() {
        let edits: [fn(&mut Record); 7] = [
            |r| r.parent = "ab".repeat(64),
            |r| r.generation = 2,
            |r| r.genesis = "ab".repeat(64),
            |r| r.entry = "ab".repeat(64),
            |r| r.data = "ab".repeat(48),
            |r| r.to.hpke_pub = "AAAA".into(),
            |r| r.to.measurement = "ab".repeat(48),
        ];
        for edit in edits {
            let bench = Bench::new().await;
            bench.pair.edit.set(edit);
            bench.fails(true, "the sender's grant").await;
            assert_eq!(bench.pair.count("accept"), 0);
        }
    }

    /// A saved grant that is not the next step of the verified sender gives no instructions.
    #[tokio::test]
    async fn a_saved_grant_must_follow_the_verified_sender() {
        let edits: [fn(&mut Record); 6] = [
            |r| r.parent = "ab".repeat(64),
            |r| r.generation = 2,
            |r| r.genesis = "ab".repeat(64),
            |r| r.from.chip_id = "ab".repeat(64),
            |r| r.from.measurement = "ab".repeat(48),
            |r| r.from.release = V2.into(),
        ];
        for edit in edits {
            for phase in [Phase::Granted, Phase::Accepted] {
                let bench = Bench::new().await;
                bench.run(true).await.unwrap();
                let settled = bench.pair.count("settle");
                let mut granted = bench.pair.granted.borrow().clone().unwrap();
                let mut record = Record::from_canonical_json(&granted.record).unwrap();
                edit(&mut record);
                granted.record = record.canonical_json().unwrap();
                // The KBS at the address of the receiver has the same old record.
                bench.pair.link.borrow_mut().as_mut().unwrap().record = granted.record.clone();
                bench.pair.granted.replace(Some(granted));
                bench.pair.phase.set(phase);
                for grant in [false, true] {
                    bench.fails(grant, "the saved grant of the sender").await;
                }
                assert_eq!(bench.pair.count("settle"), settled);
            }
        }
    }

    /// Another KBS at the address of the receiver ends no move, and gives the sender no proof.
    #[tokio::test]
    async fn only_the_receiver_of_the_record_counts_as_the_new_vm() {
        struct Other<'a>(To<'a>, fn(&mut Served));
        impl NewVm for Other<'_> {
            async fn served(&self) -> anyhow::Result<Served> {
                let mut served = self.0.served().await?;
                (self.1)(&mut served);
                Ok(served)
            }
        }
        type Edit = fn(&mut Served);
        let edits: [(Edit, bool); 6] = [
            (|_| {}, true),
            (|s| s.chain.records[0].record.push(b' '), false),
            (|s| s.chain.records.clear(), false),
            (|s| s.chip_id = "ab".repeat(64), false),
            (|s| s.measurement = "ab".repeat(48), false),
            // The identity moved on to a third VM.
            (
                |s| {
                    s.generation = 2;
                    s.chip_id = "ab".repeat(64);
                },
                true,
            ),
        ];
        for (n, (edit, ok)) in edits.into_iter().enumerate() {
            let bench = Bench::new().await;
            let pace = Pace {
                pause: Duration::from_millis(1),
                new_vm: Duration::from_millis(5),
            };
            let (from, to) = (From(&bench.pair), To(&bench.pair));
            let new = Other(To(&bench.pair), edit);
            let done = drive(
                &args(true),
                &bench.net,
                &bench.ground,
                &from,
                &to,
                &new,
                pace,
            )
            .await;
            assert_eq!(done.is_ok(), ok, "{n}: {done:?}");
            assert_eq!(bench.pair.count("settle") == 1, ok, "{n}");
        }
    }

    #[tokio::test]
    async fn the_release_list_also_holds_the_release_of_the_entry() {
        let bench = Bench::new().await;
        let dir = tempfile::tempdir().unwrap();
        let (entry, approval) = (dir.path().join("entry"), dir.path().join("approval"));
        let to_v2 = approved(SENDER, |e| e.genesis_id = "ab".repeat(16));
        std::fs::write(&entry, to_v2.entry.canonical_json().unwrap()).unwrap();
        std::fs::write(&approval, &to_v2.approval).unwrap();
        let mut args = Args {
            entry: Some(entry),
            approval: Some(approval),
            ..args(true)
        };
        // The list decides before the signed files of the release are read.
        for (only, refused) in [(vec![V1], true), (vec![V1, V2], false), (vec![""], false)] {
            args.trust.releases = only.iter().map(|t| (*t).to_owned()).collect();
            let e = bench.run_with(&args).await.unwrap_err();
            let listed = format!("{e:#}").contains("--release accepts only");
            assert_eq!(listed, refused, "{only:?}: {e:#}");
        }
        assert!(bench.pair.calls.borrow().is_empty());
    }

    /// The release kbs-v0.2.0 with the predecessor `listed`, an entry for it and its approval.
    fn approved(listed: [u8; 48], edit: impl Fn(&mut SuccessorEntry)) -> Approved {
        let release = Loaded {
            measurements: Measurements {
                measurements: vec![NEXT],
                policy: GuestPolicy(0x30000),
            },
            sums_sha256: [0; 32],
            json: format!(
                r#"{{"predecessors":{{"{V1}":["{}"]}}}}"#,
                hex::encode(listed)
            )
            .into(),
        };
        let mut entry = SuccessorEntry {
            genesis_id: String::new(),
            release: ReleaseTag::parse(V2).unwrap(),
            measurement: NEXT,
            policy: GuestPolicy(0x30000),
        };
        edit(&mut entry);
        let signature: p384::ecdsa::Signature =
            approval().0.sign(&entry.approval_message().unwrap());
        Approved {
            approval: signature.normalize_s().to_bytes().to_vec(),
            entry,
            release,
        }
    }

    #[tokio::test]
    async fn an_upgrade_needs_every_part_of_the_approved_entry() {
        let mut bench = Bench::new().await;
        let (_, descriptor) = approval();
        let authority = hex::encode(descriptor.hash().unwrap());
        bench.ground.authorities.push(descriptor);
        let kbs = establish::run_session(&series_a(), &bench.net, &bench.ground, &mut |_| {})
            .await
            .unwrap();
        let mut sender = Sender::of(&kbs, &bench.ground.roots).unwrap();
        sender.authority = authority.clone();
        let id = kbs.checked.genesis_id.clone();
        let receiver = |measurement, release: &str| Receiver {
            offer: Offer {
                data: "00".repeat(48),
                genesis_id: id.clone(),
                handoff_authority: authority.clone(),
                hpke_pub: "AAAA".into(),
                nonce: "00".repeat(32),
                release: release.into(),
                v: 1,
            },
            release: ReleaseTag::parse(release).unwrap(),
            instance: Instance {
                measurement,
                ..sender.instance.clone()
            },
        };
        let route = |receiver: &Receiver, approved: Option<&Approved>| {
            let floor = |_: &Instance| testing::TCB;
            check_route(&sender, receiver, approved, &bench.ground, &floor)
                .map_err(|e| format!("{e:#}"))
        };
        let good = |entry: &mut SuccessorEntry| entry.genesis_id = id.clone();
        let next = receiver(NEXT, V2);
        // The chain holds MAX_RECORDS moves, whatever the route.
        let mut full = establish::run_session(&series_a(), &bench.net, &bench.ground, &mut |_| {})
            .await
            .unwrap();
        for (generation, ok) in [(MAX_RECORDS - 1, true), (MAX_RECORDS, false)] {
            full.checked.generation = generation as u64;
            let mut sender = Sender::of(&full, &bench.ground.roots).unwrap();
            sender.authority = authority.clone();
            let floor = |_: &Instance| testing::TCB;
            let entry = approved(SENDER, good);
            for (receiver, entry) in [(&next, Some(&entry)), (&receiver(SENDER, V1), None)] {
                let got = check_route(&sender, receiver, entry, &bench.ground, &floor);
                assert_eq!(got.is_ok(), ok, "generation {generation}: {got:?}");
                if let Err(e) = got {
                    assert!(e.to_string().contains("no more handoffs"), "{e}");
                }
            }
        }
        assert_eq!(
            route(&next, Some(&approved(SENDER, good))),
            Ok(Route::Upgrade)
        );
        let same = receiver(SENDER, V1);
        assert_eq!(route(&same, None), Ok(Route::SameBuild));
        // The same build moves to a chip of another generation, which must meet its own floor.
        let mut turin = receiver(SENDER, V1);
        turin.instance.product = Product::Turin;
        turin.instance.chip_id = [9; 64];
        assert_eq!(route(&turin, None), Ok(Route::SameBuild));
        turin.instance.tcb.microcode -= 1;
        let e = route(&turin, None).unwrap_err();
        assert!(e.contains("the receiver runs at TCB"), "{e}");
        // Another MEASUREMENT under the same tag is another build.
        let e = route(&receiver([5; 48], V1), None).unwrap_err();
        assert!(e.contains("needs --entry"), "{e}");

        type Edit = fn(&mut SuccessorEntry);
        let edits: [(Edit, &str); 4] = [
            (|e| e.genesis_id = "ab".repeat(16), "is for the identity"),
            (
                |e| e.measurement = [3; 48],
                "the MEASUREMENT of the release",
            ),
            (|e| e.policy = GuestPolicy(0x20000), "policy of the release"),
            (
                |e| e.release = ReleaseTag::parse(V1).unwrap(),
                "is not newer",
            ),
        ];
        for (edit, want) in edits {
            let changed = approved(SENDER, |e| {
                good(e);
                edit(e);
            });
            let e = route(&next, Some(&changed)).unwrap_err();
            assert!(
                e.to_lowercase().contains(&want.to_lowercase()),
                "{want}: {e}"
            );
        }
        let mut unsigned = approved(SENDER, good);
        unsigned.approval[95] ^= 1;
        let unlisted = approved([4; 48], good);
        for (receiver, approved, want) in [
            (&next, None, "needs --entry"),
            (&next, Some(&unsigned), "the approval of the entry"),
            (&next, Some(&unlisted), "as a predecessor"),
            (
                &receiver([5; 48], V2),
                Some(&approved(SENDER, good)),
                "and the entry names",
            ),
            (
                &receiver(NEXT, "kbs-v0.3.0"),
                Some(&approved(SENDER, good)),
                "and the entry names",
            ),
        ] {
            let e = route(receiver, approved).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // The key that approves is the one of the sender's build.
        sender.authority = "ab".repeat(64);
        let floor = |_: &Instance| testing::TCB;
        let good = approved(SENDER, good);
        let e = check_route(&sender, &next, Some(&good), &bench.ground, &floor).unwrap_err();
        assert!(
            e.to_string()
                .contains("does not know the handoff authority")
        );
    }
}
