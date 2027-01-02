//! `triton kbs`: check the confidential KBS before you trust it with secrets.

pub mod debug;
mod domain;
mod establish;
pub mod handoff;
pub(crate) mod http;
pub mod protect;
pub mod release;
pub mod series;
mod transit;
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

  # Verify KBS series a. The signed trust document pins its genesis
  triton kbs verify --series a

  # Report each verification stage
  triton kbs verify --series a --verbose

  # Download kbs-v0.1.0 and print its signed MEASUREMENTs
  triton kbs fetch-release kbs-v0.1.0

  # Check the kbs-v0.1.0 files in the current folder
  triton kbs fetch-release kbs-v0.1.0 --from .";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Verify the live KBS against the signed trust document: its genesis pin, its RA-TLS
    /// certificate, a fresh evidence report and the signed files of its release.
    #[command(after_help = EXAMPLES)]
    Verify(verify::Args),
    /// Download a KBS release's measurements.json, check it against the release's signed
    /// SHA256SUMS, and save it for `verify` and `machine`.
    #[command(after_help = EXAMPLES)]
    FetchRelease(FetchArgs),
    /// Move the identity and the stored data of a KBS to a VM in receive mode.
    Handoff(Box<handoff::Args>),
    /// Build and sign the trust document.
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
    /// Read the release files from this folder in place of the GitHub release.
    #[arg(long, value_name = "DIR")]
    from: Option<PathBuf>,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Verify(args) => verify::run(args).await,
        Command::Handoff(args) => handoff::run(*args).await,
        Command::Trust(command) => trust_tool::run(command).await,
        Command::FetchRelease(args) => {
            let dir = release::dir_or_default(args.measurements.as_deref())?;
            let measured = match &args.from {
                Some(from) => release::import(&dir, &args.tag, from)?,
                None => release::fetch(&dir, &args.tag).await?,
            };
            for m in measured.measurements {
                println!("{} {}", args.tag, hex::encode(m));
            }
            println!("saved to {}", dir.join(&args.tag).display());
            Ok(())
        }
    }
}
