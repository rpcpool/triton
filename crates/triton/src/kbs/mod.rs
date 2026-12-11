//! `triton kbs`: check the confidential KBS before you trust it with secrets.

pub mod entry;
mod establish;
pub mod floor;
mod http;
pub mod release;
pub mod series;
pub mod verify;
pub mod write;

use std::path::PathBuf;

pub const EXAMPLES: &str = "\
Examples:
  # Download kbs-v0.1.0 and check its signed measurements.json
  triton kbs fetch-release kbs-v0.1.0

  # Verify KBS series a against that release and a pinned genesis hash
  triton kbs verify --series a --release kbs-v0.1.0 --revocations revocations.json --genesis <128 hex>

  # The same, with kbs_series = \"a\" and the pin in ~/.config/triton/config.toml:
  #   [kbs_genesis]
  #   a = \"<128 hex>\"
  TRITON_KBS_RELEASES=kbs-v0.1.0 triton kbs verify --no-revocations";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Verify the KBS genesis record, the live RA-TLS endpoint and a fresh evidence report,
    /// and check the genesis pin.
    #[command(after_help = EXAMPLES)]
    Verify(verify::Args),
    /// Download a KBS release's measurements.json, check it against the release's signed
    /// SHA256SUMS, and save it for `verify` and `machine`.
    #[command(after_help = EXAMPLES)]
    FetchRelease(FetchArgs),
    /// Write and check a successor entry: the approval of an upgrade handoff.
    #[command(subcommand)]
    Entry(entry::Command),
}

#[derive(clap::Args)]
pub struct FetchArgs {
    /// The release tag, such as kbs-v0.1.0.
    tag: String,
    /// Folder to save the release into, under the tag [default: ~/.cache/triton/kbs-releases].
    #[arg(long, env = "TRITON_KBS_MEASUREMENTS", value_name = "DIR")]
    measurements: Option<PathBuf>,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Verify(args) => verify::run(args).await,
        Command::Entry(command) => entry::run(command).await,
        Command::FetchRelease(args) => {
            let dir = match args.measurements {
                Some(d) => d,
                None => release::default_dir()?,
            };
            for m in release::fetch(&dir, &args.tag).await? {
                println!("{} {} {}", m.release, m.product, hex::encode(m.measurement));
            }
            println!("saved to {}", dir.join(&args.tag).display());
            Ok(())
        }
    }
}
