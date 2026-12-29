//! `triton kbs handoff`: moves the identity and the stored data of a KBS to a VM in receive mode.
//! It relays the messages, and the two VMs check each other. It keeps no file: a repeated run
//! reads where the two VMs are and continues from there.

mod peers;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use triton_attest::handoff::offer_report_data;
use triton_attest::trust::check_move;

use self::peers::{Document, Failure, Listener, Offer, PIECE_LEN, Phase, Receives, Sends, Status};
use super::establish::{self, Ground, Net};
use super::release;
use super::trust::Trusted;
use super::verify::{Checked, Live, Policy, TrustArgs};

/// The failed data calls that end a run when the copy never passes its furthest piece.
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

A move to another build needs the published trust document to list both releases.

Run the same command again after a failure. It continues where the two VMs are. Before the \
sender gave the grant, --abort lets its writes go on.

If the receiver is lost after the grant, run the command again with a new receiver. First make \
sure that the lost VM and its disk are gone: two VMs must never serve one identity.";

#[derive(clap::Args)]
#[command(long_about = LONG_ABOUT)]
pub struct Args {
    #[command(flatten)]
    trust: TrustArgs,
    /// The handoff listener of the VM that serves the series, where the command verifies it. Its
    /// host opens it on 127.0.0.1 alone, so give the local end of a tunnel to that host.
    #[arg(long, value_name = "ADDR:PORT")]
    sender: SocketAddr,
    /// The handoff listener of the VM that `triton-kbs-launch run --receive` started, where the
    /// command verifies the new holder. Its host opens it on 127.0.0.1 alone too.
    #[arg(long, value_name = "ADDR:PORT", required_unless_present = "abort")]
    receiver: Option<SocketAddr>,
    /// Move the identity. The sender never takes writes again after its grant.
    #[arg(long)]
    grant: bool,
    /// Let the writes of a sender go on that gave no grant, and stop.
    #[arg(long, conflicts_with = "grant")]
    abort: bool,
}

/// What the handoff does, for the operator to check.
fn plan(sender: &Checked, receiver: &Live, bytes: u64) -> String {
    let vm = |vm: &Live| {
        format!(
            "{} on {} chip {}\n             MEASUREMENT {}\n             TCB {}\n",
            vm.release, vm.product, vm.chip_id, vm.measurement, vm.tcb
        )
    };
    format!(
        "series       {}, genesis {}\nsender       {}receiver     {}needs        {} MiB free on the receiver\n",
        sender.series,
        sender.genesis,
        vm(&sender.evidence),
        vm(receiver),
        bytes.div_ceil(1 << 20)
    )
}

const NEXT_STEPS: &str = "
The new VM serves the identity.

1. Point the host name of the series at the new VM.
2. Wait for one lifetime of the DNS record, then run `triton kbs verify`. Until then a client
   may read old data from the sender.
3. Stop the sender and delete its disk.
";

pub async fn run(args: Args) -> anyhow::Result<()> {
    let sender = Listener::new(args.sender)?;
    if args.abort {
        let done = sender.abort().await;
        done.map_err(|why| why.at("the sender", "let its writes go on"))?;
        println!("The sender takes writes again.");
        return Ok(());
    }
    let receiver = args.receiver.context("pass --receiver")?;
    let dir = release::dir_or_default(args.trust.measurements.as_deref())?;
    let ground = Ground::compiled()?;
    // The VM that this run verifies is the one that it freezes.
    let net = establish::Live::new(dir.clone(), Some(args.sender))?;
    let new = establish::Live::new(dir, Some(receiver))?;
    let receiver = Listener::new(receiver)?;
    let served = async || establish::run(&args.trust, &new, &ground, &mut |_| {}).await;
    let text = drive(&args, &net, &ground, &sender, &receiver, &served, PACE).await?;
    print!("{text}");
    Ok(())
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

/// The checks of one move, which every step of a run shares.
struct Move<'a, S, R> {
    sender: Checked,
    trusted: Trusted,
    ground: &'a Ground,
    from: &'a S,
    to: &'a R,
    pace: Pace,
}

impl<S: Sends, R: Receives> Move<'_, S, R> {
    fn document(&self) -> Document {
        Document {
            document: self.trusted.json.clone(),
            signature: self.trusted.signature.clone(),
        }
    }

    /// The receiver's offer over the data that it holds, and its VM. The sender makes the same
    /// checks. Here they run before any write stops.
    async fn receiver(&self) -> anyhow::Result<(Offer, Live)> {
        let offer = self.to.offer().await;
        let offer = offer.map_err(|why| why.at("the receiver", "make an offer"))?;
        let (Ok(data), Ok(key)) = (offer.data[..].try_into(), offer.key[..].try_into()) else {
            bail!("the receiver's offer has another form");
        };
        let ground = self.ground;
        let vm = Policy::of(&self.trusted.signed, ground.floor)
            .verify(
                &offer.report,
                &offer.vcek,
                offer_report_data(data, key),
                &ground.roots,
            )
            .context("the receiver's offer")?;
        check_move(
            &self.sender.evidence.build,
            &vm.build,
            &self.trusted.json,
            &self.trusted.signature,
            &ground.trust_key.key,
        )?;
        Ok((offer, vm))
    }

    /// Stops the writes and copies every piece that the receiver does not hold yet.
    async fn copy(&self) -> anyhow::Result<()> {
        let frozen = self.from.freeze().await;
        frozen.map_err(|why| why.at("the sender", "stop its writes"))?;
        let source = self.from.status().await;
        let source = source.map_err(|why| why.at("the sender", "give its status"))?;
        ensure!(
            source.phase != Phase::Serving,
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
        let mut furthest = 0;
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
                // A receiver that lost its pieces takes them again, and that is no progress.
                if at + done > furthest {
                    furthest = at + done;
                    failed = 0;
                }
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
                    now.snapshot == source.snapshot,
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

    /// Gets the grant for the data that the receiver holds, and gives it to the receiver. It
    /// must still run the build `checked`, whose signed files this run checked.
    async fn grant(&self, checked: &Live) -> anyhow::Result<()> {
        let (offer, vm) = self.receiver().await?;
        ensure!(
            vm.build == checked.build,
            "the receiver runs {} now, and the checks ran on {}. It gets no grant",
            vm.release,
            checked.release
        );
        let document = self.document();
        let granted = self.from.grant(&offer, &document).await;
        let granted = granted.map_err(|why| why.at("the sender", "give the grant"))?;
        match self.to.accept(&granted, &document).await {
            // The receiver may hold the identity now. Only the new VM can show it.
            Ok(()) | Err(Failure::Unknown(_)) => Ok(()),
            Err(why) => Err(why.at("the receiver", "accept the grant")),
        }
    }
}

/// Waits until the VM at `--receiver` serves the identity with the hash `genesis`.
async fn wait_for(
    served: &impl AsyncFn() -> anyhow::Result<Checked>,
    to: &impl Receives,
    genesis: &str,
    pace: Pace,
) -> anyhow::Result<()> {
    let started = Instant::now();
    loop {
        let why = match (to.status().await, served().await) {
            (Ok(status), _) if status.phase == Phase::Receiving => bail!(
                "the receiver did not take the identity, and its console names the reason. Run \
                 the command again"
            ),
            // The sender stays in this phase for good.
            (Ok(status), _) if status.phase == Phase::Granted => {
                bail!("the VM at --receiver gave its identity away. Check that address")
            }
            (Ok(_), Ok(new)) if new.genesis != genesis => {
                bail!("the VM at --receiver has another genesis. Check that address")
            }
            (Ok(_), Ok(_)) => return Ok(()),
            (Err(why), _) => why.at("the receiver", "give its status"),
            (_, Err(why)) => why,
        };
        if started.elapsed() >= pace.new_vm {
            return Err(why.context(
                "the sender gave its grant, and no new VM serves the identity. Start the \
                 receiver on its disk and run the command again. If its disk is lost for good, \
                 use a new receiver",
            ));
        }
        tokio::time::sleep(pace.pause).await;
    }
}

/// Runs one handoff as far as the flags allow. Returns what the operator reads.
async fn drive(
    args: &Args,
    net: &impl Net,
    ground: &Ground,
    from: &impl Sends,
    to: &impl Receives,
    served: &impl AsyncFn() -> anyhow::Result<Checked>,
    pace: Pace,
) -> anyhow::Result<String> {
    let (sender, trusted) = establish::run_trusted(&args.trust, net, ground, &mut |_| {})
        .await
        .context("verify the sender")?;
    let step = Move {
        sender,
        trusted,
        ground,
        from,
        to,
        pace,
    };
    let source = from.status().await;
    let source = source.map_err(|why| why.at("the sender", "give its status"))?;
    let granted = match source.phase {
        Phase::Receiving => bail!("the VM at --sender waits for a handoff and holds no identity"),
        Phase::Granted => true,
        Phase::Serving | Phase::Frozen => false,
    };
    let mut out = String::new();
    if granted {
        out.push_str("The sender gave a grant before, and it takes no write.\n");
    }
    match to.status().await {
        Ok(target) if target.phase == Phase::Receiving => {
            let (_, vm) = step.receiver().await?;
            establish::check_release(&vm, net)
                .await
                .context("verify the receiver")?;
            out.push_str(&plan(&step.sender, &vm, source.bytes));
            check_room(&source, &target)?;
            if !args.grant {
                out.push_str(
                    "\nEvery check passed and nothing changed. To move the identity, run the \
                     command again with --grant.\nThe sender takes no write from then on.\n",
                );
                return Ok(out);
            }
            let moved = async {
                step.copy().await?;
                step.grant(&vm).await
            };
            moved.await.context(
                "The writes of the sender may stay stopped. Run the same command again. If the \
                 sender gave no grant yet, --abort lets them go on",
            )?;
        }
        // The receiver of an earlier run may hold the identity.
        _ if granted && args.grant => {}
        _ if granted => {
            out.push_str(
                "The receiver waits for no grant. Run the command with --grant to continue.\n",
            );
            return Ok(out);
        }
        Ok(_) => bail!("the VM at --receiver holds an identity: a handoff needs a blank disk"),
        Err(why) => return Err(why.at("the receiver", "give its status")),
    }
    wait_for(served, to, &step.sender.genesis, pace).await?;
    out.push_str(NEXT_STEPS);
    Ok(out)
}

#[cfg(all(test, target_os = "linux"))]
mod live;

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use triton_attest::testing;

    use super::peers::Granted;
    use super::*;
    use crate::kbs::establish::tests::{Fake, V1, fixture_genesis, ground, published, series_a};
    use crate::kbs::trust::tests::signed;

    const V2: &str = "kbs-v0.2.0";
    /// The pieces of the data: more than one call moves, and a short last piece.
    const PIECES: u64 = 5;
    const PER_CALL: u64 = 2;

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
    }

    /// Both VMs of a move. They follow the phases of the real ones.
    struct Pair {
        dir: tempfile::TempDir,
        net: Fake,
        /// The sender: its phase and the boot that made its snapshot.
        phase: Cell<Phase>,
        boot: Cell<u8>,
        /// The receiver: its build, its key, the snapshot and the pieces that it holds, and
        /// whether it holds the identity.
        build: Cell<u8>,
        key: Cell<u8>,
        held: RefCell<(String, Vec<u8>)>,
        accepted: Cell<bool>,
        free: Cell<u64>,
        broken: Cell<Option<(&'static str, Break)>>,
        /// The receiver loses all its pieces at each batch after the first.
        forgets: Cell<bool>,
        /// `--receiver` leads to the sender, which gave its grant.
        looped: Cell<bool>,
        /// Another empty receiver of this build takes the place of the first at the freeze.
        replaced: Cell<Option<u8>>,
        /// The KBS at `--receiver` has another genesis.
        stranger: Cell<bool>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl Pair {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                net: Fake::fixture(),
                phase: Cell::new(Phase::Serving),
                boot: Cell::new(1),
                build: Cell::new(0x11),
                key: Cell::new(1),
                held: RefCell::new(("00".repeat(16), Vec::new())),
                accepted: Cell::new(false),
                free: Cell::new(1 << 30),
                broken: Cell::new(None),
                forgets: Cell::new(false),
                looped: Cell::new(false),
                replaced: Cell::new(None),
                stranger: Cell::new(false),
                calls: RefCell::default(),
            }
        }

        fn piece(&self, index: u64) -> Vec<u8> {
            let len = if index + 1 == PIECES { 100 } else { PIECE_LEN };
            vec![self.boot.get() ^ index as u8; len]
        }

        fn all(&self) -> Vec<u8> {
            (0..PIECES).flat_map(|i| self.piece(i)).collect()
        }

        fn digest(data: &[u8]) -> Vec<u8> {
            use sha2::Digest as _;
            sha2::Sha384::digest(data).to_vec()
        }

        fn snapshot(&self) -> String {
            hex::encode([self.boot.get(); 16])
        }

        /// Notes the call and runs `act` as the planned failure of `step` allows.
        fn step<T>(
            &self,
            step: &'static str,
            act: impl FnOnce() -> Result<T, Failure>,
        ) -> Result<T, Failure> {
            self.calls.borrow_mut().push(step);
            match self.broken.get() {
                Some((name, how)) if name == step => {
                    self.broken.set(None);
                    if how == Break::After {
                        act()?;
                    }
                    Err(lost())
                }
                _ => act(),
            }
        }

        async fn run(&self, grant: bool) -> anyhow::Result<String> {
            let at = "127.0.0.1:1".parse().unwrap();
            let args = Args {
                trust: series_a(),
                sender: at,
                receiver: Some(at),
                grant,
                abort: false,
            };
            let pace = Pace {
                pause: Duration::from_millis(1),
                new_vm: Duration::from_millis(30),
            };
            let ground = ground(self.dir.path());
            let served = async || {
                let mut new = establish::run(&series_a(), &self.net, &ground, &mut |_| {}).await?;
                ensure!(
                    self.accepted.get() || self.looped.get(),
                    "connection refused"
                );
                if self.stranger.get() {
                    new.genesis = "07".repeat(48);
                }
                Ok(new)
            };
            let (from, to) = (From(self), To(self));
            drive(&args, &self.net, &ground, &from, &to, &served, pace).await
        }

        async fn fails(&self, want: &str) {
            let e = format!("{:#}", self.run(true).await.unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
        }

        /// The move is complete, with every byte of the data.
        fn moved(&self, text: &str) {
            assert!(text.ends_with(NEXT_STEPS), "{text}");
            assert!(self.accepted.get() && self.held.borrow().1 == self.all());
            assert_eq!(self.phase.get(), Phase::Granted);
        }
    }

    struct From<'a>(&'a Pair);
    struct To<'a>(&'a Pair);

    impl Sends for From<'_> {
        async fn status(&self) -> Result<Status, Failure> {
            Ok(Status {
                phase: self.0.phase.get(),
                snapshot: self.0.snapshot(),
                pieces: PIECES,
                bytes: 2 * self.0.all().len() as u64,
            })
        }

        async fn freeze(&self) -> Result<(), Failure> {
            self.0.step("freeze", || {
                if self.0.phase.get() == Phase::Serving {
                    self.0.phase.set(Phase::Frozen);
                }
                if let Some(build) = self.0.replaced.take() {
                    self.0.build.set(build);
                    self.0.key.set(2);
                }
                Ok(())
            })
        }

        async fn abort(&self) -> Result<(), Failure> {
            unreachable!("only the flag aborts")
        }

        async fn data(&self, snapshot: &str, from: u64) -> Result<Vec<u8>, Failure> {
            self.0.step("data", || {
                if self.0.phase.get() == Phase::Serving || snapshot != self.0.snapshot() {
                    return Err(Failure::Refused(403));
                }
                let call = from..PIECES.min(from + PER_CALL);
                Ok(call.flat_map(|i| self.0.piece(i)).collect())
            })
        }

        async fn grant(&self, offer: &Offer, document: &Document) -> Result<Granted, Failure> {
            self.0.step("grant", || {
                assert!(!document.document.is_empty());
                if offer.data != Pair::digest(&self.0.all()) {
                    return Err(Failure::Refused(403));
                }
                self.0.phase.set(Phase::Granted);
                Ok(Granted {
                    sealed: vec![offer.key[1]],
                    report: Vec::new(),
                    vcek: Vec::new(),
                })
            })
        }
    }

    impl Receives for To<'_> {
        async fn status(&self) -> Result<Status, Failure> {
            let held = self.0.held.borrow();
            Ok(Status {
                phase: match self.0.accepted.get() {
                    _ if self.0.looped.get() => self.0.phase.get(),
                    true => Phase::Serving,
                    false => Phase::Receiving,
                },
                snapshot: held.0.clone(),
                pieces: held.1.len().div_ceil(PIECE_LEN) as u64,
                bytes: self.0.free.get(),
            })
        }

        async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Result<(), Failure> {
            self.0.step("take", || {
                let mut held = self.0.held.borrow_mut();
                if held.0 != snapshot {
                    *held = (snapshot.to_owned(), Vec::new());
                }
                if self.0.forgets.get() && from > 0 {
                    held.1.clear();
                    return Err(lost());
                }
                if held.1.len() as u64 != from * PIECE_LEN as u64 {
                    return Err(Failure::Refused(403));
                }
                held.1.extend(pieces);
                Ok(())
            })
        }

        async fn offer(&self) -> Result<Offer, Failure> {
            self.0.step("offer", || {
                let data = Pair::digest(&self.0.held.borrow().1);
                let key = [self.0.key.get(); 97];
                let report = testing::signed_report(&testing::ReportFields {
                    report_data: offer_report_data(data[..].try_into().unwrap(), &key),
                    measurement: [self.0.build.get(); 48],
                    policy: 0x30000,
                    ..Default::default()
                });
                Ok(Offer {
                    data,
                    key: key.to_vec(),
                    report,
                    vcek: testing::VCEK_DER.to_vec(),
                })
            })
        }

        async fn accept(&self, granted: &Granted, _: &Document) -> Result<(), Failure> {
            self.0.step("accept", || {
                assert_eq!(granted.sealed, [self.0.key.get()]);
                self.0.accepted.set(true);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn without_the_grant_flag_nothing_changes() {
        let pair = Pair::new();
        let text = pair.run(false).await.unwrap();
        assert!(text.contains("nothing changed"), "{text}");
        assert_eq!(pair.phase.get(), Phase::Serving);
        assert_eq!(*pair.calls.borrow(), ["offer"]);
    }

    #[tokio::test]
    async fn a_move_ends_at_a_verified_new_vm_and_a_second_run_changes_nothing() {
        let pair = Pair::new();
        pair.moved(&pair.run(true).await.unwrap());
        let calls = pair.calls.borrow().len();
        let again = pair.run(false).await.unwrap();
        assert!(again.contains("The receiver waits for no grant"), "{again}");
        pair.moved(&pair.run(true).await.unwrap());
        assert_eq!(pair.calls.borrow().len(), calls);
    }

    #[tokio::test]
    async fn a_repeated_run_finishes_the_move_after_any_lost_message() {
        for step in ["freeze", "data", "take", "offer", "grant", "accept"] {
            for how in [Break::Before, Break::After] {
                let pair = Pair::new();
                pair.broken.set(Some((step, how)));
                let text = match pair.run(true).await {
                    Ok(text) => text,
                    Err(_) => pair.run(true).await.unwrap(),
                };
                pair.moved(&text);
            }
        }
    }

    #[tokio::test]
    async fn a_copy_that_never_passes_its_furthest_piece_ends() {
        let pair = Pair::new();
        pair.forgets.set(true);
        let limit = Duration::from_secs(5);
        let run = tokio::time::timeout(limit, pair.fails("copy the data"));
        run.await.expect("the copy has no end");
        // Each failure is the second batch after a first one.
        let calls = pair.calls.take();
        let taken = calls.iter().filter(|call| **call == "take").count();
        assert_eq!(taken as u32, 2 * TRIES);
        // The next run ends the move.
        pair.forgets.set(false);
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn a_new_receiver_takes_the_place_of_one_that_is_lost_after_the_grant() {
        let pair = Pair::new();
        pair.broken.set(Some(("accept", Break::Before)));
        pair.fails("did not take the identity").await;
        assert_eq!(pair.phase.get(), Phase::Granted);
        // Another disk, and a sender that started again: its snapshot is a new one.
        pair.key.set(2);
        pair.held.replace(("00".repeat(16), Vec::new()));
        pair.boot.set(2);
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn only_the_new_holder_of_the_same_identity_ends_a_move() {
        let pair = Pair::new();
        pair.stranger.set(true);
        pair.fails("another genesis").await;
        assert_eq!(pair.phase.get(), Phase::Granted);
        pair.stranger.set(false);
        pair.looped.set(true);
        pair.fails("gave its identity away").await;
        pair.looped.set(false);
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn only_an_approved_newer_build_gets_an_offer_through() {
        let mut pair = Pair::new();
        pair.build.set(0x22);
        pair.fails("not in the allowlist").await;
        let genesis = fixture_genesis();
        pair.net
            .serve(&signed(&[(V1, 0x11), ("kbs-v0.0.9", 0x22)], "a", &genesis));
        pair.fails("not newer").await;
        assert_eq!(pair.phase.get(), Phase::Serving);
        pair.net.releases.insert(V2.into(), published(0x22));
        pair.net
            .serve(&signed(&[(V1, 0x11), (V2, 0x22)], "a", &genesis));
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn no_write_stops_without_the_signed_files_of_the_receiver() {
        let mut pair = Pair::new();
        pair.build.set(0x22);
        let releases = [(V1, 0x11), (V2, 0x22)];
        pair.net.serve(&signed(&releases, "a", &fixture_genesis()));
        for grant in [false, true] {
            let e = format!("{:#}", pair.run(grant).await.unwrap_err());
            assert!(e.contains("signed files of KBS release kbs-v0.2.0"), "{e}");
        }
        pair.net.releases.insert(V2.into(), published(0x33));
        pair.fails("another MEASUREMENT or policy").await;
        assert_eq!(pair.phase.get(), Phase::Serving);
        assert_eq!(pair.calls.take(), ["offer"; 3]);
        pair.net.releases.insert(V2.into(), published(0x22));
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn a_receiver_of_another_build_than_the_checked_one_gets_no_grant() {
        let mut pair = Pair::new();
        let releases = [(V1, 0x11), (V2, 0x22)];
        pair.net.serve(&signed(&releases, "a", &fixture_genesis()));
        pair.replaced.set(Some(0x22));
        let e = format!("{:#}", pair.run(true).await.unwrap_err());
        assert!(e.contains("runs kbs-v0.2.0 now"), "{e}");
        assert!(e.contains("Run the same command again"), "{e}");
        assert!(e.contains("--abort lets them go on"), "{e}");
        assert!(!pair.calls.borrow().contains(&"grant"));
        assert_eq!(pair.phase.get(), Phase::Frozen);
        // The next run checks the new build before it gives the grant.
        pair.fails("signed files of KBS release kbs-v0.2.0").await;
        assert_eq!(pair.phase.get(), Phase::Frozen);
        pair.net.releases.insert(V2.into(), published(0x22));
        pair.moved(&pair.run(true).await.unwrap());
    }

    #[tokio::test]
    async fn a_move_needs_a_blank_receiver_with_room() {
        let pair = Pair::new();
        pair.free.set(10);
        pair.fails("free bytes").await;
        pair.accepted.set(true);
        pair.fails("needs a blank disk").await;
        assert_eq!(pair.phase.get(), Phase::Serving);
    }
}
