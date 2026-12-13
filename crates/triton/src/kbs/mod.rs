//! `triton kbs`: check the confidential KBS before you trust it with secrets.

pub mod domain;
pub mod entry;
mod establish;
mod http;
pub mod release;
pub mod series;
pub mod trust;
mod trust_tool;
pub mod verify;
pub mod write;

use std::path::PathBuf;

/// `$XDG_DATA_HOME/triton/kbs`, or `~/.local/share/triton/kbs`.
pub fn data_root() -> anyhow::Result<PathBuf> {
    Ok(
        crate::machine::config::xdg_dir("XDG_DATA_HOME", ".local/share")?
            .join("triton")
            .join("kbs"),
    )
}

pub const EXAMPLES: &str = "\
Examples:
  # Verify the current production KBS, which the trust document names
  triton kbs verify

  # Verify KBS series a against a genesis hash that you pin yourself
  triton kbs verify --series a --genesis <128 hex>

  # The same, with kbs_series = \"a\" and the pin in ~/.config/triton/config.toml:
  #   [kbs_genesis]
  #   a = \"<128 hex>\"
  triton kbs verify

  # Download kbs-v0.1.0 and print its signed MEASUREMENTs
  triton kbs fetch-release kbs-v0.1.0";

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
    /// Build and check the signed trust document. The approval key stays offline.
    #[command(subcommand)]
    Trust(trust_tool::Command),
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
        Command::Trust(command) => trust_tool::run(command),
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
