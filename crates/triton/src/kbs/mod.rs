//! `triton kbs`: check the confidential KBS before you trust it with secrets.

pub mod verify;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Verify the KBS genesis record and the live RA-TLS endpoint, and check the genesis pin.
    Verify(verify::Args),
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Verify(args) => verify::run(args).await,
    }
}
