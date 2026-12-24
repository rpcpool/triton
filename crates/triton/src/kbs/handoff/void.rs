//! `triton kbs void`: ends a grant whose receiver is lost for good, so the sender takes writes
//! again. The approval key signs the statement offline. This command never signs.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail, ensure};
use triton_attest::GenesisRecord;
use triton_attest::handoff::chain::Chain;
use triton_attest::handoff::{Record, Void};

use super::peers::{Listener, Phase, Sends, Status, VoidRequest};
use crate::kbs::entry::raw_signature;
use crate::kbs::establish::{self, Established, Ground, Net};
use crate::kbs::release;
use crate::kbs::verify::TrustArgs;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the statement that voids the grant of a sender, and the bytes to sign.
    Prepare(Box<PrepareArgs>),
    /// Give the signed statement to the sender.
    Send(SendArgs),
}

#[derive(clap::Args)]
pub struct PrepareArgs {
    #[command(flatten)]
    trust: TrustArgs,
    /// The handoff listener of the sender, as for `triton kbs handoff`.
    #[arg(long, value_name = "ADDR:PORT")]
    sender: SocketAddr,
    /// Verify the sender at this public address in place of the DNS address of the series.
    #[arg(long, value_name = "ADDR:PORT")]
    public: Option<SocketAddr>,
    /// The public address of the lost receiver. A VM that has the identity there stops the
    /// command.
    #[arg(long, value_name = "ADDR:PORT")]
    receiver_public: SocketAddr,
    /// Where to write `void.json` and `void.tbs`.
    #[arg(long, default_value = ".")]
    out: PathBuf,
}

#[derive(clap::Args)]
pub struct SendArgs {
    /// The handoff listener of the sender.
    #[arg(long, value_name = "ADDR:PORT")]
    sender: SocketAddr,
    /// The statement, as `prepare` wrote it.
    #[arg(long, value_name = "FILE")]
    statement: PathBuf,
    /// An ECDSA P-384 SHA-384 signature over the `.tbs` file, DER or raw 96 bytes.
    #[arg(long, value_name = "FILE")]
    signature: PathBuf,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Prepare(args) => prepare(*args).await,
        Command::Send(args) => send(args).await,
    }
}

async fn prepare(args: PrepareArgs) -> anyhow::Result<()> {
    let dir = release::dir_or_default(args.trust.measurements.as_deref())?;
    let net = establish::Live::new(dir.clone(), args.public)?;
    let ground = Ground::compiled()?;
    let kbs = establish::run_session(&args.trust, &net, &ground, &mut |_| {})
        .await
        .context("verify the sender")?;
    let status = Listener::new(args.sender)?.status().await;
    let status = status.map_err(|why| why.at("the sender", "give its status"))?;
    // The new VM may answer at its own address, or at the name of the series already.
    let elsewhere = [
        establish::Live::new(dir.clone(), Some(args.receiver_public))?,
        establish::Live::new(dir, None)?,
    ];
    let statement = statement(&kbs, &status, &elsewhere).await?;
    let (json, tbs) = (args.out.join("void.json"), args.out.join("void.tbs"));
    for (path, bytes) in [
        (&json, statement.canonical_json()?),
        (&tbs, statement.message()?),
    ] {
        std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))?;
    }
    println!(
        "The statement says that the receiver on chip {} never serves generation {} of series {}.",
        statement.chip_id, statement.generation, statement.series
    );
    println!("Sign it only when the disk of that receiver is destroyed.");
    println!(
        "Sign {} with the offline approval key: ECDSA P-384 with SHA-384.",
        tbs.display()
    );
    println!(
        "Then run: triton kbs void send --sender {} --statement {} --signature <file>",
        args.sender,
        json.display()
    );
    Ok(())
}

/// The statement for the grant that the sender gave. None of `elsewhere` may have the handoff.
pub(super) async fn statement(
    kbs: &Established,
    status: &Status,
    elsewhere: &[impl Net],
) -> anyhow::Result<Void> {
    match status.phase {
        Phase::Granted => {}
        Phase::Accepted => bail!("the receiver holds the identity, so the grant stays"),
        _ => bail!("the sender gave no grant"),
    }
    let record = Record::from_canonical_json(&status.record)?;
    ensure!(
        record.genesis == kbs.checked.genesis
            && Some(record.generation) == kbs.checked.generation.checked_add(1),
        "the grant is not the next step of this KBS"
    );
    for net in elsewhere {
        // An address that answers nothing is what a lost receiver looks like.
        let Ok(session) = net.session(&kbs.checked.url).await else {
            continue;
        };
        let chain = Chain::from_json(&session.handoffs)?;
        ensure!(
            chain
                .records
                .iter()
                .all(|link| link.record != status.record),
            "the receiver serves the identity. Run `triton kbs handoff` again to finish the move"
        );
    }
    let genesis = GenesisRecord::from_json(&kbs.session.genesis)?;
    Ok(Void::of(
        &record,
        &genesis.doc.genesis_id,
        &genesis.doc.series,
    )?)
}

async fn send(args: SendArgs) -> anyhow::Result<()> {
    let read =
        |path: &PathBuf| std::fs::read(path).with_context(|| format!("read {}", path.display()));
    let request = VoidRequest {
        statement: read(&args.statement)?,
        signature: raw_signature(&read(&args.signature)?)?.to_vec(),
    };
    let sent = Listener::new(args.sender)?.void(&request).await;
    sent.map_err(|why| why.at("the sender", "void its grant"))?;
    println!("The sender holds the identity and takes writes again.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use triton_attest::handoff::chain::Link;
    use triton_attest::handoff::{RecordFrom, RecordTo};

    use super::*;
    use crate::kbs::establish::tests::{Fake, ground, series_a};

    fn record(kbs: &Established) -> Record {
        let (chip_id, measurement) = ("ab".repeat(64), "11".repeat(48));
        Record {
            ca_epoch: 0,
            data: "22".repeat(48),
            entry: String::new(),
            from: RecordFrom {
                chip_id: chip_id.clone(),
                measurement: measurement.clone(),
                release: "kbs-v0.1.0".into(),
            },
            generation: 1,
            genesis: kbs.checked.genesis.clone(),
            grants: 1,
            parent: kbs.checked.genesis.clone(),
            to: RecordTo {
                chip_id,
                handoff_authority: kbs.checked.live[0].handoff_authority.clone(),
                hpke_pub: "AAAA".into(),
                measurement,
                release: "kbs-v0.1.0".into(),
            },
            v: triton_attest::handoff::VERSION,
        }
    }

    fn status(phase: Phase, record: &Record) -> Status {
        Status {
            phase,
            snapshot: "00".repeat(16),
            pieces: 0,
            bytes: 0,
            record: record.canonical_json().unwrap(),
            series: String::new(),
        }
    }

    /// A KBS whose chain holds the handoff of `record`.
    fn holding(record: &Record) -> Fake {
        let mut net = Fake::fixture();
        let mut chain = Chain::from_json(&net.session.handoffs).unwrap();
        chain.records.push(Link {
            accept_report: vec![1],
            accept_vcek: vec![1],
            approval: Vec::new(),
            entry: Vec::new(),
            record: record.canonical_json().unwrap(),
            report: vec![1],
            vcek: vec![1],
        });
        net.session.handoffs = chain.to_json().unwrap();
        net
    }

    #[tokio::test]
    async fn a_statement_needs_an_open_grant_that_no_vm_took() {
        let dir = tempfile::tempdir().unwrap();
        let kbs = establish::run_session(
            &series_a(),
            &Fake::fixture(),
            &ground(dir.path()),
            &mut |_| {},
        )
        .await
        .unwrap();
        let record = record(&kbs);
        let granted = status(Phase::Granted, &record);
        let down = Fake::fixture();
        down.down.set(true);
        // The receiver answers nothing, and the name of the series still leads to the sender.
        let lost = [down, Fake::fixture()];
        let made = statement(&kbs, &granted, &lost).await.unwrap();
        assert_eq!(made.record, hex::encode(record.hash().unwrap()));
        assert_eq!((made.generation, made.series.as_str()), (1, "a"));

        for (phase, why) in [
            (Phase::Accepted, "so the grant stays"),
            (Phase::Serving, "gave no grant"),
            (Phase::Frozen, "gave no grant"),
        ] {
            let e = statement(&kbs, &status(phase, &record), &lost).await;
            assert!(format!("{:#}", e.unwrap_err()).contains(why));
        }
        // The receiver has the identity at its own address, or at the name of the series.
        for at in 0..2 {
            let mut elsewhere = [Fake::fixture(), Fake::fixture()];
            elsewhere[at] = holding(&record);
            let e = statement(&kbs, &granted, &elsewhere).await.unwrap_err();
            assert!(format!("{e:#}").contains("the receiver serves the identity"));
        }
        // An answer that is no chain proves nothing about the receiver.
        let mut odd = Fake::fixture();
        odd.session.handoffs = b"{}".to_vec();
        assert!(statement(&kbs, &granted, &[odd]).await.is_err());

        let edits: [fn(&mut Record); 2] = [|r| r.generation = 2, |r| r.genesis = "ab".repeat(64)];
        for edit in edits {
            let mut other = record.clone();
            edit(&mut other);
            let e = statement(&kbs, &status(Phase::Granted, &other), &lost).await;
            assert!(format!("{:#}", e.unwrap_err()).contains("not the next step"));
        }
    }
}
